//! Explicit cooperative removal of ordinary completed interactive allocations.
//! No process-quiescence claim, force flag, recursive fallback, or replay of an
//! uncertain dispatch. Existing retained inspection is the physical authority.
use super::*;
use crate::{
    config::Config,
    removal_journal::{self as journal, Record},
};
use serde::Serialize;
type Result<T> = std::result::Result<T, String>;
fn checked<T, E: std::fmt::Debug + 'static>(r: std::result::Result<T, E>) -> Result<T> {
    r.map_err(|e| budget_stop(&e).unwrap_or_else(|| format!("{e:?}")))
}
/// The text of a stop by the SQL budget, for the errors that can hold one.
fn budget_stop(e: &dyn std::any::Any) -> Option<String> {
    use crate::store::StoreError;
    if let Some(e) = e.downcast_ref::<rusqlite::Error>() {
        return crate::store::budget_stopped(e).then(|| crate::store::database_failure(e).into());
    }
    let e = match e.downcast_ref::<std::io::Error>() {
        Some(e) => e.get_ref()?.downcast_ref::<StoreError>(),
        None => e.downcast_ref::<StoreError>(),
    }?;
    e.is_budget_stop().then(|| e.to_string())
}
/// The refusal for a store or repository lock of another Work command. The
/// CLI waits on it: it is returned only before this removal writes anything.
pub(crate) const LOCKED: &str = "locked by another work command";
fn unlocked<T>(r: crate::store::Result<T>) -> Result<T> {
    match r {
        Err(crate::store::StoreError::Io(e)) if e.kind() == std::io::ErrorKind::WouldBlock => {
            Err(LOCKED.into())
        }
        other => checked(other),
    }
}
fn unlocked_common(r: std::io::Result<AllocationCommonLock>) -> Result<AllocationCommonLock> {
    match r {
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Err(LOCKED.into()),
        other => checked(other),
    }
}
// Open decision: the public wording of an uncertain commit. Until it is made a
// failed COMMIT here prints the SQLite error it always printed.
fn commit(tx: rusqlite::Transaction<'_>) -> Result<()> {
    match crate::store::commit(tx) {
        Err(crate::store::StoreError::CommitUncertain(source)) => checked(Err(source)),
        other => checked(other),
    }
}
#[derive(Serialize)]
pub(crate) struct Report {
    pub checkout: Uuid,
    pub path: PathBuf,
    pub outcome: &'static str,
    pub charge_retained: bool,
    pub preserved_refs: Vec<String>,
    pub next_action: &'static str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ignored_files: Vec<String>,
    /// The preview of a held checkout's release: commits that only its private
    /// reflog or ORIG_HEAD name, which the release loses.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unpreserved_commits: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discarded: Option<journal::Discarded>,
    /// With `--delete-branch`: what became of the branch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch: Option<BranchResult>,
    /// The folders of the checkout that got the write bit of the owner before
    /// Git removed it (see `writable`).
    #[serde(skip_serializing_if = "is_zero")]
    pub made_writable: usize,
    /// A folder on disk again: what it holds, which removal deletes (see
    /// `leftover`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leftover: Option<leftover::Leftover>,
}
fn is_zero(count: &usize) -> bool {
    *count == 0
}
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct BranchResult {
    pub name: String,
    pub deleted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
}
/// What the caller states for one removal.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Options {
    pub confirmed: bool,
    pub discard: bool,
    pub delete_branch: bool,
    pub no_preserve: bool,
    /// The caller says that the ignored files are not work. On Linux it takes
    /// the path of Git's own check; on macOS, and with `discard`, it changes
    /// nothing.
    pub delete_ignored: bool,
}
/// The commits that the record's preserved refs name: none with `--no-preserve`.
fn preserved(record: &Record) -> &[String] {
    if record.no_preserve {
        &[]
    } else {
        &record.roots
    }
}
fn references(checkout: Uuid, roots: &[String]) -> Vec<String> {
    roots
        .iter()
        .map(|oid| format!("refs/work-preserved/{checkout}/{oid}"))
        .collect()
}
fn report(checkout: Uuid, path: PathBuf, roots: &[String], removed: bool) -> Report {
    Report {
        checkout,
        path,
        outcome: if removed { "removed" } else { "preview" },
        charge_retained: !removed,
        preserved_refs: references(checkout, roots),
        next_action: if removed {
            "none; branches and local recovery refs retained"
        } else {
            "stop all agents and editors, then repeat with --confirm-stopped"
        },
        ignored_files: Vec::new(),
        unpreserved_commits: Vec::new(),
        discarded: None,
        branch: None,
        made_writable: 0,
        leftover: None,
    }
}
fn completion(store: &Store, checkout: Uuid) -> Result<crate::allocate::Allocation> {
    let _phase = store.sql_phase();
    if checked(crate::finish::task_open(&store.conn, checkout))? {
        return Err("task not finished; record its end with work finish TASK_OR_ID --outcome succeeded|failed|abandoned, then run the same command again; capacity held".into());
    }
    checked(crate::finish::interactive_completion(&store.conn, checkout))
}
fn history(store: &Store, checkout: Uuid) -> Result<Option<journal::History>> {
    let _phase = store.sql_phase();
    checked(journal::history(&store.conn, checkout))
}
#[cfg(not(target_os = "macos"))]
fn incomplete_inspection(reasons: &[IncompleteReason], about: Option<&str>) -> String {
    let mut message = format!("inspection incomplete: {reasons:?}");
    if reasons.contains(&IncompleteReason::UnsupportedGit) {
        message.push_str("; requires a `git version MAJOR.MINOR.PATCH` line from selected Git and a supported repository layout");
    }
    if let Some(about) = about {
        message.push_str("; ");
        message.push_str(about);
    }
    message
}
#[cfg(not(target_os = "macos"))]
fn clean(
    invocation: &crate::git::GitInvocation,
    store: &mut Store,
    checkout: Uuid,
) -> Result<(Captured, Vec<String>)> {
    let policies = checked(crate::disposal::validate(crate::disposal::PolicyDocument {
        format: 1,
        policies: vec![],
    }))?;
    let mut captured = checked(collect_with_git(
        invocation,
        store,
        checkout,
        &policies,
        #[cfg(test)]
        None,
    ))?;
    if captured.observation.coverage() != Coverage::Complete {
        return Err(incomplete_inspection(
            captured.observation.reasons(),
            captured.observation.about(),
        ));
    }
    if !captured.observation.findings().is_empty() {
        return Err("dirty, untracked or ignored content; commit or move it before removal".into());
    }
    let private_dir = identity(
        &captured
            .context
            .as_ref()
            .ok_or("context missing")?
            .allocation,
    )?
    .private_git_dir
    .clone();
    let physical = captured
        .physical
        .as_mut()
        .ok_or("missing retained inspection")?;
    let inputs = &mut physical.before;
    checked(recovery_refs::sync::persistent_manifest(&inputs.common))?;
    let b = &mut captured.budget;
    for name in checked(inputs.private.list(b"", b))? {
        let accepted = accepted_private(&name, || {
            Ok(checked(inputs.private.optional(&name, b))?.is_some_and(|bytes| bytes.is_empty()))
        })?;
        if !accepted {
            return Err(unsupported_private(&private_dir, &name));
        }
        if name == b"logs"
            && checked(inputs.private.list(b"logs", b))?
                .iter()
                .any(|name| name != b"HEAD")
        {
            return Err("unsupported private reflog".into());
        }
    }
    let roots = checked(preservation::interactive_roots(inputs, b))?;
    // A completed commit message is redundant only if its exact text is in a
    // commit being preserved. An edited/draft message remains a hold.
    if let Some(message) = checked(inputs.private.optional(b"COMMIT_EDITMSG", b))? {
        let path = &captured
            .context
            .as_ref()
            .ok_or("context missing")?
            .allocation
            .destination;
        let mut found = false;
        for root in &roots {
            let bytes = checked(git_success(
                Some(path),
                &["show", "-s", "--format=%B", root],
                b"",
                b,
            ))?;
            if bytes.strip_suffix(b"\n") == Some(message.as_slice()) {
                found = true;
                break;
            }
        }
        if !found {
            return Err("unpreserved private commit message".into());
        }
    }
    checked(physical.recheck(b)).map_err(|e| format!("retained physical recheck: {e}"))?;
    Ok((captured, roots))
}
/// The files of a checkout's private Git folder that removal accepts without
/// `--discard`. Any other file belongs to a caller. A fetch writes FETCH_HEAD:
/// it names commits of a remote, and holds no work.
const PRIVATE_GIT_FILES: [&[u8]; 10] = [
    b"HEAD",
    b"index",
    b"commondir",
    b"gitdir",
    b"work-lease.json",
    b"ORIG_HEAD",
    b"logs",
    b"refs",
    b"COMMIT_EDITMSG",
    b"FETCH_HEAD",
];
/// The files that removal accepts only when they are empty. With rerere on,
/// each commit and merge writes MERGE_RR; it holds work only while it names a
/// conflict.
const EMPTY_PRIVATE_GIT_FILES: [&[u8]; 1] = [b"MERGE_RR"];
/// Whether removal accepts the file `name` of a private Git folder; `empty`
/// tells whether that file is empty.
fn accepted_private(name: &[u8], empty: impl FnOnce() -> Result<bool>) -> Result<bool> {
    Ok(PRIVATE_GIT_FILES.contains(&name) || (EMPTY_PRIVATE_GIT_FILES.contains(&name) && empty()?))
}
/// Whether `path` is an empty regular file.
fn empty_file(path: &Path) -> Result<bool> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|e| format!("{}: {e}; capacity held", path.display()))?;
    Ok(metadata.is_file() && metadata.len() == 0)
}
/// The first file of the private Git folder `dir` that removal does not accept.
fn private_artifact(dir: &Path) -> Result<Option<std::ffi::OsString>> {
    let folder =
        std::fs::read_dir(dir).map_err(|e| format!("private Git folder: {e}; capacity held"))?;
    for entry in folder {
        let name = entry
            .map_err(|e| format!("private Git folder: {e}; capacity held"))?
            .file_name();
        if !accepted_private(name.as_bytes(), || empty_file(&dir.join(&name)))? {
            return Ok(Some(name));
        }
    }
    Ok(None)
}
/// The commits that ORIG_HEAD and the reflog of HEAD in the private Git
/// folder `private` name, and that no ref and none of `roots` holds: Git
/// deletes their last names with the folder. Up to ten, then `...`.
fn lost(
    invocation: &crate::git::GitInvocation,
    private: &Path,
    common: &str,
    roots: &[String],
) -> Result<Vec<String>> {
    let read = |name: &str| match std::fs::read_to_string(private.join(name)) {
        Ok(text) => Ok(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(format!("private Git folder: {e}; capacity held")),
    };
    let mut named = BTreeSet::new();
    for oid in read("ORIG_HEAD")?.split_whitespace().take(1).chain(
        read("logs/HEAD")?
            .lines()
            .flat_map(|line| line.split(' ').take(2)),
    ) {
        if !oid.bytes().all(|c| c == b'0') {
            named.insert(simple::object_id(oid)?);
        }
    }
    if named.is_empty() {
        return Ok(Vec::new());
    }
    let mut args = vec![
        "--git-dir",
        common,
        "rev-list",
        "--ignore-missing",
        "--max-count=11",
    ];
    args.extend(named.iter().map(String::as_str));
    args.extend(["--not", "--all"]);
    args.extend(roots.iter().map(String::as_str));
    let output = simple::success(invocation, None, "git rev-list", &args)?;
    let mut commits: Vec<String> = String::from_utf8(output)
        .map_err(|_| "invalid Git object id")?
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    if commits.len() > 10 {
        commits.truncate(10);
        commits.push("...".into());
    }
    Ok(commits)
}
/// The refusal for the file `name` of the private Git folder `private`.
fn unsupported_private(private: &Path, name: &[u8]) -> String {
    format!(
        "unsupported private Git artifact {}: work does not know whether it holds work; \
         inspect it, keep what you need, delete it, then run the same command again; \
         capacity held",
        private.join(std::ffi::OsStr::from_bytes(name)).display()
    )
}
fn identity(a: &crate::allocate::Allocation) -> Result<&crate::identity::CheckoutIdentity> {
    a.identity
        .as_ref()
        .ok_or_else(|| "missing checkout identity".into())
}
/// The refusal for a folder at the destination of `a` that is not the
/// checkout of the record; `failed` names the check that failed.
fn not_checkout(a: &crate::allocate::Allocation, failed: &str) -> String {
    format!(
        "the folder {} is not the checkout of this store ({failed}); work deletes nothing in it; capacity held",
        a.destination.display()
    )
}
/// The identity of the folder at the destination of `a` when it is the
/// checkout of the record: its inspection succeeds with Git stopped at the
/// folder (no symbolic link, `--show-toplevel` is the folder itself, the back
/// link of its private Git folder names its `.git`), its path, private Git
/// folder and common Git folder are those of the record, and Git of the common
/// Git folder lists it. Each removal calls it after the guard and before its
/// first Git command in a folder that is there; a folder that fails refuses
/// with `not_checkout`.
fn own_checkout(
    invocation: &crate::git::GitInvocation,
    a: &crate::allocate::Allocation,
) -> Result<crate::identity::CheckoutIdentity> {
    let recorded = a
        .identity
        .as_ref()
        .ok_or_else(|| not_checkout(a, "the record has no checkout identity"))?;
    let current =
        crate::identity::CheckoutIdentity::inspect_folder_with_git(invocation, &a.destination)
            .map_err(|e| not_checkout(a, &e.to_string()))?;
    let failed = if current.path != recorded.path {
        "its path is not the path of the record"
    } else if current.private_git_dir != recorded.private_git_dir {
        "its .git names another private Git folder"
    } else if current.common_git_dir != recorded.common_git_dir {
        "its common Git folder is not that of the record"
    } else {
        let common = recorded
            .common_git_dir
            .to_str()
            .ok_or("unsupported common path")?;
        if simple::registered_in(invocation, common, &a.destination)? {
            return Ok(current);
        }
        "Git of the common Git folder does not list it"
    };
    Err(not_checkout(a, failed))
}
fn record(
    store: &Store,
    a: &crate::allocate::Allocation,
    roots: Vec<String>,
    b: &mut Budget,
) -> Result<Record> {
    let identity = identity(a)?;
    let common = checked(filesystem::Manifest::new(&identity.common_git_dir, b))?;
    let parent = checked(filesystem::Manifest::new(
        a.destination.parent().ok_or("missing parent")?,
        b,
    ))?;
    let private_parent = checked(filesystem::Manifest::new(
        identity
            .private_git_dir
            .parent()
            .ok_or("missing private parent")?,
        b,
    ))?;
    let _phase = store.sql_phase();
    let (allocation,finish_operation)=checked(store.conn.query_row("SELECT a.record,f.operation FROM allocations a JOIN task_finishes f ON a.checkout=f.checkout WHERE a.checkout=?1",[a.checkout.to_string()],|r|Ok((r.get(0)?,r.get(1)?))))?;
    Ok(Record {
        version: 1,
        allocation,
        finish_operation,
        common: common.root_dev_ino(),
        parent: parent.root_dev_ino(),
        private_parent: private_parent.root_dev_ino(),
        roots,
        discarded: None,
        delete_branch: None,
        no_preserve: false,
        delete_ignored: false,
    })
}
/// Whether a folder whose device and inode are `current` now is the folder that
/// the removal `record` of `a` names as `recorded`: the same inode, and the same
/// device or, after a reboot, any device. The record keeps no boot of its own;
/// the checkout identity has the boot of the start. A parent recorded on another
/// device than the checkout had at its start tells that the removal began in a
/// later boot than the start. Then a boot other than that of the start does not
/// show a reboot since the removal, and the device must be equal.
fn same_folder(
    a: &crate::allocate::Allocation,
    record: &Record,
    recorded: (u64, u64),
    current: (u64, u64),
) -> Result<bool> {
    let identity = identity(a)?;
    if record.parent.0 != identity.directory.device {
        return Ok(current == recorded);
    }
    checked(crate::identity::same_folder(identity, recorded, current))
}
#[cfg(not(target_os = "macos"))]
fn preserve(a: &crate::allocate::Allocation, roots: &[String], b: &mut Budget) -> Result<()> {
    for (reference, root) in references(a.checkout, roots).iter().zip(roots) {
        let output = checked(git(
            Some(&a.destination),
            &["show-ref", "--verify", "--hash", reference],
            b"",
            b,
        ))?;
        if output.code == 0 {
            if output.stdout != format!("{root}\n").as_bytes() {
                return Err("recovery ref collision".into());
            }
        } else {
            // CAS never replaces existing refs. Unsupported/malformed state fails.
            checked(git_success(
                Some(&a.destination),
                &[
                    "-c",
                    "core.logAllRefUpdates=false",
                    "update-ref",
                    "--no-deref",
                    reference,
                    root,
                    &"0".repeat(root.len()),
                ],
                b"",
                b,
            ))?;
        }
    }
    Ok(())
}
#[cfg(not(target_os = "macos"))]
fn verify_refs(
    common: &mut filesystem::Manifest,
    roots: &[String],
    checkout: Uuid,
    format: ObjectFormat,
    b: &mut Budget,
) -> Result<()> {
    let mut refs = match checked(common.optional(b"packed-refs", b))? {
        Some(bytes) => checked(packed_refs(&bytes, format))?,
        None => BTreeMap::new(),
    };
    checked(collect_refs(common, b"refs", 0, format, b, &mut refs))?;
    for (reference, root) in references(checkout, roots).iter().zip(roots) {
        if refs.get(reference.as_bytes()).map(Vec::as_slice) != Some(root.as_bytes()) {
            return Err("preservation ref missing or changed".into());
        }
    }
    Ok(())
}
/// The refusal for a removal whose record has only the intent: `found` tells
/// what is at the destination of `a`, and `act` what a person can do.
#[cfg(not(target_os = "macos"))]
fn outcome_unknown(a: &crate::allocate::Allocation, found: &str, act: &str) -> String {
    format!(
        "previous removal outcome unknown: the folder {} {found}; work does not run the removal again; {act}, then run the same command again; capacity held",
        a.destination.display()
    )
}
/// Whether the parent of the destination of `a` and its common Git folder are
/// still those of the removal `record`, which `absent` asks after a delete.
#[cfg(not(target_os = "macos"))]
fn retained(a: &crate::allocate::Allocation, record: &Record) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let parent = a.destination.parent().ok_or("missing parent")?;
    for (path, recorded, changed) in [
        (parent, record.parent, PARENT_CHANGED),
        (&identity(a)?.common_git_dir, record.common, COMMON_CHANGED),
    ] {
        let now = std::fs::symlink_metadata(path).map_err(|e| format!("{changed}: {e}"))?;
        if !same_folder(a, record, recorded, (now.dev(), now.ino()))? {
            return Err(changed.into());
        }
    }
    Ok(())
}
#[cfg(not(target_os = "macos"))]
const PARENT_CHANGED: &str = "removal parent identity changed";
#[cfg(not(target_os = "macos"))]
const COMMON_CHANGED: &str = "common identity changed";
/// Fresh native absence plus retained parent identities. Never merely Path::exists.
#[cfg(not(target_os = "macos"))]
fn absent(a: &crate::allocate::Allocation, record: &Record, b: &mut Budget) -> Result<()> {
    let identity = identity(a)?;
    let mut parent = checked(filesystem::Manifest::new(
        a.destination.parent().ok_or("missing parent")?,
        b,
    ))?;
    if !same_folder(a, record, record.parent, parent.root_dev_ino())? {
        return Err(PARENT_CHANGED.into());
    }
    checked(
        parent.absent(
            a.destination
                .file_name()
                .ok_or("missing basename")?
                .as_bytes(),
            b,
        ),
    )?;
    checked(parent.sync_path(b"", true, b))?;
    checked(parent.recheck(b))?;
    let mut common = checked(filesystem::Manifest::new(&identity.common_git_dir, b))?;
    checked(recovery_refs::sync::persistent_manifest(&common))?;
    if !same_folder(a, record, record.common, common.root_dev_ino())? {
        return Err(COMMON_CHANGED.into());
    }
    // Native Git removes the now-empty worktrees directory when deleting its
    // last registration. Anchor that absence at the retained common directory.
    match common.absent(b"worktrees", b) {
        Ok(()) => checked(common.sync_path(b"", true, b))?,
        Err(IncompleteReason::UnsupportedGit) => {
            // Git may recreate this disposable parent for another checkout.
            // Resolve the target under the retained common directory instead of
            // trusting the original disposable parent's inode.
            let mut registration = b"worktrees/".to_vec();
            registration.extend(
                identity
                    .private_git_dir
                    .file_name()
                    .ok_or("missing private basename")?
                    .as_bytes(),
            );
            checked(common.absent(&registration, b))?;
            checked(common.sync_path(b"worktrees", true, b))?;
            checked(common.sync_path(b"", true, b))?;
        }
        Err(e) => return Err(format!("private registration absence: {e:?}")),
    }
    let format = if record.roots[0].len() == 40 {
        ObjectFormat::Sha1
    } else {
        ObjectFormat::Sha256
    };
    if !record.no_preserve {
        verify_refs(&mut common, &record.roots, a.checkout, format, b)?;
    }
    let common_path = identity
        .common_git_dir
        .to_str()
        .ok_or("unsupported common path")?;
    let listing = checked(git_success(
        None,
        &[
            "--git-dir",
            common_path,
            "worktree",
            "list",
            "--porcelain",
            "-z",
        ],
        b"",
        b,
    ))?;
    let mut target = b"worktree ".to_vec();
    target.extend(a.destination.as_os_str().as_bytes());
    if listing.split(|c| *c == 0).any(|field| field == target) {
        return Err("registration still present".into());
    }
    checked(common.recheck(b)).map_err(|e| format!("absence common recheck: {e}"))?;
    Ok(())
}
#[allow(clippy::too_many_arguments)] // Keep retained guard, context and budget explicit at the commit boundary.
fn publish(
    store: &mut Store,
    guard: &crate::checkout_guard::CheckoutGuard,
    a: &crate::allocate::Allocation,
    operation: Uuid,
    record: &Record,
    phase: &str,
    context: Option<&Context>,
    b: &mut Budget,
) -> Result<()> {
    let lease = checked(store.authority_lease())?;
    checked(guard.revalidate_under_lease(store, &lease))?;
    let authority = store.authority_identity().clone();
    let schema = store.schema_participation();
    let role = store.schema_role();
    let _phase = store.sql_phase();
    let tx = checked(
        store
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate),
    )?;
    checked(role.validate(&tx))?;
    checked(crate::finish::interactive_completion(&tx, a.checkout))?;
    let previous = checked(journal::history(&tx, a.checkout))?;
    match (phase, previous) {
        ("intent", None) => {}
        ("native_succeeded", Some(h))
            if h.phase == "intent" && h.operation == operation && h.record == *record => {}
        ("removed", Some(h))
            if h.phase == "native_succeeded" && h.operation == operation && h.record == *record => {
        }
        _ => return Err("removal journal changed".into()),
    }
    if let Some(context) = context {
        let fresh = checked(snapshot_in_transaction(
            &tx, &authority, &schema, role, a.checkout, b,
        ))?;
        if fresh.canonical != context.canonical {
            return Err("lifecycle context changed".into());
        }
    }
    if phase == "removed" {
        let changed = checked(tx.execute(
            "UPDATE checkouts SET state='retired',ready=0 WHERE id=?1 AND state='held' AND ready=0",
            [a.checkout.to_string()],
        ))?;
        if changed != 1 {
            return Err("charge state changed".into());
        }
    }
    checked(journal::emit(&tx, a.checkout, operation, phase, record))?;
    checked(b.check())?;
    commit(tx)
}
// The Linux inspection path needs kernel features that macOS lacks. On macOS,
// Git's own refusal of modified and untracked files is the safety check. When
// the caller discards local content, both platforms use Git's own removal.
mod held_start;
pub(crate) use held_start::released_history;
mod leftover;
mod simple;
mod writable;
#[cfg(target_os = "macos")]
pub(crate) use simple::command;
#[cfg(not(target_os = "macos"))]
pub(crate) fn command(
    invocation: &crate::git::GitInvocation,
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
    if discard {
        return simple::command(invocation, config, checkout, options);
    }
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
    if let Some(h) = history(&store, checkout)? {
        if h.record.discarded.is_some() || h.record.delete_ignored {
            // A discard removal, or one whose caller said that ignored files
            // are not work, continues, or is reported, on its own path.
            drop((common, guard, store));
            return simple::command(invocation, config, checkout, options);
        }
        if h.phase == "removed" && simple::present(a)? {
            return leftover::retired(invocation, a, &h, confirmed);
        }
        let mut b = Budget::with_git(invocation);
        if h.phase == "intent" {
            match (simple::present(a)?, simple::registered(invocation, a)?) {
                // Git stopped half way: it deleted the registration and left
                // the folder, which work deletes when it is the folder of the
                // record.
                (true, false) => {
                    // Before the delete: the proof after it needs both folders.
                    retained(a, &h.record).map_err(|e| not_checkout(a, &e))?;
                    return leftover::half_way(
                        invocation,
                        (&mut store, &guard, &mut common),
                        a,
                        &h,
                        confirmed,
                        || absent(a, &h.record, &mut b).map_err(|e| format!("absence check: {e}")),
                    );
                }
                (true, true) => {
                    return Err(outcome_unknown(
                        a,
                        "is there and Git lists it",
                        "inspect the folder, keep what you need, remove it with git worktree remove PATH",
                    ));
                }
                (false, true) => {
                    return Err(outcome_unknown(
                        a,
                        "is gone, but Git still lists it",
                        "when the folder is gone for good, remove its registration with git worktree remove PATH",
                    ));
                }
                (false, false) => {}
            }
            // Git removed the checkout, and work stopped before its record.
            absent(a, &h.record, &mut b).map_err(|e| {
                outcome_unknown(
                    a,
                    &format!("is gone and Git does not list it, but the proof of that is incomplete ({e})"),
                    "fix the cause",
                )
            })?;
        } else {
            absent(a, &h.record, &mut b)?;
        }
        checked(common.revalidate(&store))?;
        checked(guard.revalidate(&store))?;
        if h.phase == "intent" {
            let roots = preserved(&h.record);
            if !confirmed {
                return Ok(Report {
                    next_action: "Git removed the checkout in an earlier removal that work did not record; the removal can be completed: stop all agents and editors, then repeat with --confirm-stopped",
                    ..report(checkout, a.destination.clone(), roots, false)
                });
            }
            // The record is fixed: a request of this command counts too. The
            // interrupted removal can be days old, so another worktree can
            // have the branch checked out: it stays, as for a held start.
            let requested = delete_branch.then(|| a.request.branch.clone()).flatten();
            let mut requested = h.record.delete_branch.clone().or(requested);
            let mut kept = None;
            if let Some(name) = &requested {
                if held_start::checked_out(invocation, &identity(a)?.common_git_dir, name)? {
                    kept = requested.take().map(held_start::kept_checked_out);
                }
            }
            let branch = simple::reconcile(invocation, &mut store, &guard, a, &h, requested)?;
            return Ok(Report {
                branch: branch.or(kept),
                ..report(checkout, a.destination.clone(), roots, true)
            });
        }
        let finishing = h.phase == "native_succeeded";
        if finishing && !confirmed {
            return Err(
                "native removal recorded; repeat with --confirm-stopped to reconcile capacity"
                    .into(),
            );
        }
        let branch = simple::delete_branch(invocation, a, &h.record, finishing)?;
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
        return Ok(Report {
            branch,
            ..report(checkout, a.destination.clone(), preserved(&h.record), true)
        });
    }
    if delete_ignored {
        // Git's own check: it refuses modified and untracked files, and
        // deletes the ignored ones, hard-linked ones too.
        drop((common, guard, store));
        return simple::command(invocation, config, checkout, options);
    }
    if simple::present(a)? {
        own_checkout(invocation, a)?;
    }
    let (mut first, roots) =
        clean(invocation, &mut store, checkout).map_err(|e| format!("initial collection: {e}"))?;
    if no_preserve {
        simple::on_remotes(invocation, a, &roots)?;
    }
    if !confirmed {
        let shown: &[String] = if no_preserve { &[] } else { &roots };
        return Ok(report(checkout, a.destination.clone(), shown, false));
    }
    let mut record = record(&store, a, roots.clone(), &mut first.budget)?;
    record.delete_branch = delete_branch.then(|| a.request.branch.clone()).flatten();
    record.no_preserve = no_preserve;
    checked(
        first
            .physical
            .as_ref()
            .ok_or("missing physical inputs")?
            .recheck(&mut first.budget),
    )?;
    if !no_preserve {
        preserve(a, &roots, &mut first.budget)?;
    }
    // Before the intent, so that a folder whose mode work cannot change
    // refuses with no intent recorded, and the same command can run again;
    // before the final collection, whose census holds the modes it gives.
    let made_writable = writable::make_writable(&a.destination)?;
    // Our create-only refs changed common administration. Start a fresh retained
    // collection; do not waive the earlier collector's change detection.
    let (mut final_capture, final_roots) =
        clean(invocation, &mut store, checkout).map_err(|e| format!("final collection: {e}"))?;
    if roots != final_roots {
        return Err("private roots changed during preservation".into());
    }
    let physical = final_capture
        .physical
        .as_mut()
        .ok_or("missing final inputs")?;
    let b = &mut final_capture.budget;
    if !no_preserve {
        verify_refs(
            &mut physical.before.common,
            &roots,
            checkout,
            physical.before.format,
            b,
        )?;
    }
    checked(recovery_refs::sync::sync_objects(
        &physical.before.common,
        b,
    ))
    .map_err(|e| format!("object sync: {e}"))?;
    if !no_preserve {
        checked(recovery_refs::sync::sync_refs(
            &physical.before.common,
            &references(checkout, &roots),
            physical.before.common.contains(b"packed-refs"),
            b,
        ))?;
    }
    // Validate connectivity and object contents for every root before erasing
    // the only private reflog which may name it.
    let args: Vec<_> = std::iter::once("fsck")
        .chain(["--full", "--no-reflogs"])
        .chain(roots.iter().map(String::as_str))
        .collect();
    checked(git_success(Some(&a.destination), &args, b"", b))?;
    checked(physical.recheck(b)).map_err(|e| format!("retained physical recheck: {e}"))?;
    if no_preserve {
        simple::on_remotes(invocation, a, &roots)?;
    }
    checked(common.revalidate(&store))?;
    checked(guard.revalidate(&store))?;
    let operation = Uuid::now_v7();
    publish(
        &mut store,
        &guard,
        a,
        operation,
        &record,
        "intent",
        final_capture.context.as_ref(),
        b,
    )?;
    #[cfg(test)]
    tests::boundary("after_intent")?;
    checked(common.revalidate(&store))?;
    checked(guard.revalidate(&store))?;
    checked(physical.recheck(b)).map_err(|e| format!("retained physical recheck: {e}"))?;
    let identity = identity(a)?;
    checked(git_success(
        None,
        &[
            "--git-dir",
            identity
                .common_git_dir
                .to_str()
                .ok_or("unsupported common path")?,
            "worktree",
            "remove",
            "--",
            a.destination.to_str().ok_or("unsupported checkout path")?,
        ],
        b"",
        b,
    ))?;
    #[cfg(test)]
    tests::boundary("after_native")?;
    // A fresh budget: the inspection before the native removal must not leave
    // too little of it to prove and record what Git did.
    let b = &mut Budget::with_git(invocation);
    absent(a, &record, b).map_err(|e| format!("absence check: {e}"))?;
    publish(
        &mut store,
        &guard,
        a,
        operation,
        &record,
        "native_succeeded",
        None,
        b,
    )?;
    #[cfg(test)]
    tests::boundary("after_result")?;
    absent(a, &record, b).map_err(|e| format!("absence check: {e}"))?;
    checked(common.revalidate(&store))?;
    let branch = simple::delete_branch(invocation, a, &record, true)?;
    publish(
        &mut store, &guard, a, operation, &record, "removed", None, b,
    )?;
    Ok(Report {
        branch,
        made_writable,
        ..report(checkout, a.destination.clone(), preserved(&record), true)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspection::fixture::ManagedFixture;
    use std::process::{Command, Output};
    thread_local! {
        static STOP: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
    }
    pub(super) fn boundary(stage: &str) -> Result<()> {
        if STOP.with_borrow(|stop| stop.as_deref() == Some(stage)) {
            Err("injected interruption".into())
        } else {
            Ok(())
        }
    }
    #[test]
    fn failed_commit_keeps_the_sqlite_error_text() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys=ON;
             CREATE TABLE parents(id INTEGER PRIMARY KEY);
             CREATE TABLE children(parent REFERENCES parents(id) DEFERRABLE INITIALLY DEFERRED);",
        )
        .unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute("INSERT INTO children VALUES(1)", []).unwrap();
        let message = commit(tx).unwrap_err();
        assert!(message.starts_with("SqliteFailure("), "{message}");
    }
    #[test]
    #[cfg(not(target_os = "macos"))]
    fn unsupported_git_explains_layout_without_mislabeling_other_holds() {
        let message = incomplete_inspection(&[IncompleteReason::UnsupportedGit], None);
        assert!(message.contains("supported repository layout"), "{message}");
        assert_eq!(
            incomplete_inspection(&[IncompleteReason::Changed], None),
            "inspection incomplete: [Changed]"
        );
    }
    #[test]
    fn cli_child() {
        let Ok(args) = std::env::var("WORK_REMOVAL_TEST_ARGS") else {
            return;
        };
        STOP.with_borrow_mut(|stop| *stop = std::env::var("WORK_REMOVAL_TEST_STOP").ok());
        let args: Vec<String> = serde_json::from_str(&args).unwrap();
        crate::cli::dispatch_public(&args.into_iter().map(Into::into).collect::<Vec<_>>());
        std::process::exit(0);
    }
    fn invoke(f: &ManagedFixture, args: &[&str], stop: Option<&str>) -> Output {
        let config = f.temp.path().join("interactive.toml");
        std::fs::write(
            &config,
            format!(
                "store_dir={:?}\ntrusted_registry={:?}\nroots=[{:?}]\n",
                f.temp.path().join("authority"),
                f.temp.path().join("registry"),
                f.root
            ),
        )
        .unwrap();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "inspection::removal::tests::cli_child",
                "--nocapture",
            ])
            .env("WORK_CONFIG", config)
            .env(
                "WORK_REMOVAL_TEST_ARGS",
                serde_json::to_string(args).unwrap(),
            )
            .env_remove("WORK_REMOVAL_TEST_STOP");
        if let Some(stop) = stop {
            command.env("WORK_REMOVAL_TEST_STOP", stop);
        }
        command.output().unwrap()
    }
    #[track_caller]
    fn json(output: Output) -> serde_json::Value {
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        serde_json::from_str(
            stdout
                .lines()
                .find(|line| line.starts_with('{'))
                .expect("JSON output"),
        )
        .unwrap()
    }
    #[test]
    fn recorded_native_success_reconciles_capacity_once_through_cli() {
        let f = ManagedFixture::new("sha1", "2");
        json(invoke(&f, &["finish", "inspection"], None));
        let interrupted = invoke(
            &f,
            &["remove", "inspection", "--confirm-stopped"],
            Some("after_result"),
        );
        assert!(!interrupted.status.success(), "{interrupted:?}");
        assert!(!f.allocation.destination.exists());
        assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 1);
        // Cooperative Git creates a new worktrees parent after removing the last
        // registration. That must not strand an acknowledged removal's charge.
        let other = f.root.join("other");
        let output = Command::new("git")
            .current_dir(&f.repo)
            .args(["worktree", "add", "-b", "other"])
            .arg(&other)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            json(invoke(
                &f,
                &["remove", "inspection", "--confirm-stopped"],
                None
            ))["outcome"],
            "removed"
        );
        let id = f.allocation.checkout.to_string();
        assert_eq!(
            json(invoke(&f, &["remove", &id, "--confirm-stopped"], None))["outcome"],
            "removed"
        );
        assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 0);
    }
    #[test]
    #[cfg(target_os = "macos")]
    fn interrupted_mac_removal_completes_on_rerun() {
        for stage in ["after_intent", "after_native"] {
            let f = ManagedFixture::recovery("sha1", "2");
            json(invoke(&f, &["finish", "inspection"], None));
            let interrupted = invoke(
                &f,
                &["remove", "inspection", "--confirm-stopped"],
                Some(stage),
            );
            assert!(!interrupted.status.success(), "{stage}: {interrupted:?}");
            assert_eq!(f.allocation.destination.exists(), stage == "after_intent");
            assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 1);
            let removed = json(invoke(
                &f,
                &["remove", "inspection", "--confirm-stopped"],
                None,
            ));
            assert_eq!(removed["outcome"], "removed", "{stage}");
            assert!(!f.allocation.destination.exists(), "{stage}");
            assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 0);
        }
    }
    #[test]
    fn interrupted_discard_completes_only_with_the_same_options() {
        #[cfg(target_os = "macos")]
        let f = ManagedFixture::recovery("sha1", "2");
        #[cfg(not(target_os = "macos"))]
        let f = ManagedFixture::new("sha1", "2");
        let half = f.allocation.destination.join("half.txt");
        std::fs::write(&half, "half\n").unwrap();
        json(invoke(&f, &["finish", "inspection"], None));
        let discard = ["remove", "inspection", "--confirm-stopped", "--discard"];
        let interrupted = invoke(&f, &discard, Some("after_intent"));
        assert!(!interrupted.status.success(), "{interrupted:?}");
        assert!(half.is_file());
        let plain = invoke(&f, &["remove", "inspection", "--confirm-stopped"], None);
        assert!(!plain.status.success(), "{plain:?}");
        assert!(
            String::from_utf8_lossy(&plain.stderr).contains("recorded with --discard"),
            "{plain:?}"
        );
        assert!(half.is_file());
        let removed = json(invoke(&f, &discard, None));
        assert_eq!(removed["outcome"], "removed");
        assert_eq!(removed["discarded"]["untracked"]["paths"][0], "half.txt");
        assert!(!f.allocation.destination.exists());
        assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 0);
    }
    /// Give a finished checkout's records another device number and, when
    /// `boot_id` is given, another boot: what a reboot leaves behind.
    #[cfg(target_os = "linux")]
    fn record_other_device(f: &ManagedFixture, boot_id: Option<&str>) {
        rewrite_records(
            f,
            |identity| {
                if let Some(boot_id) = boot_id {
                    identity.boot_id = boot_id.into();
                }
                identity.directory.device += 1;
            },
            |_| {},
        );
    }
    /// Change the records of the finished checkout of `f`: `identity` changes
    /// the checkout identity of its allocation, which the receipt of its finish
    /// and each event of its removal name, and `removal` changes the record of
    /// each event of its removal.
    fn rewrite_records(
        f: &ManagedFixture,
        identity: impl FnOnce(&mut crate::identity::CheckoutIdentity),
        removal: impl Fn(&mut Record),
    ) {
        use sha2::Digest;
        let conn =
            rusqlite::Connection::open(f.temp.path().join("authority/store.sqlite")).unwrap();
        let checkout = f.allocation.checkout.to_string();
        let (record, receipt): (String, String) = conn
            .query_row(
                "SELECT a.record,f.record FROM allocations a JOIN task_finishes f ON f.checkout=a.checkout WHERE a.checkout=?1",
                [&checkout],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let mut allocation: crate::allocate::Allocation = serde_json::from_str(&record).unwrap();
        identity(allocation.identity.as_mut().unwrap());
        let record = serde_json::to_string(&allocation).unwrap();
        let mut receipt: serde_json::Value = serde_json::from_str(&receipt).unwrap();
        receipt["identity"] = serde_json::to_value(&allocation.identity).unwrap();
        receipt["allocation_digest"] =
            serde_json::to_value(<[u8; 32]>::from(sha2::Sha256::digest(&record))).unwrap();
        conn.execute(
            "UPDATE allocations SET record=?1 WHERE checkout=?2",
            (&record, &checkout),
        )
        .unwrap();
        conn.execute(
            "UPDATE task_finishes SET record=?1 WHERE checkout=?2",
            (receipt.to_string(), &checkout),
        )
        .unwrap();
        let events: Vec<(i64, String)> = conn
            .prepare("SELECT sequence,payload FROM outbox WHERE json_extract(payload,'$.type')='interactive_removal' AND json_extract(payload,'$.checkout')=?1")
            .unwrap()
            .query_map([&checkout], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(|row| row.unwrap())
            .collect();
        for (sequence, payload) in events {
            let mut event: crate::events::Event = serde_json::from_str(&payload).unwrap();
            let crate::events::Event::InteractiveRemoval {
                record: removed, ..
            } = &mut event
            else {
                unreachable!()
            };
            let mut changed: Record = serde_json::from_str(removed).unwrap();
            changed.allocation = record.clone();
            removal(&mut changed);
            *removed = serde_json::to_string(&changed).unwrap();
            conn.execute(
                "UPDATE outbox SET payload=?1 WHERE sequence=?2",
                (crate::events::payload(&event).unwrap(), sequence),
            )
            .unwrap();
        }
    }
    /// The device and inode of the folder `path`.
    fn dev_ino(path: &Path) -> (u64, u64) {
        use std::os::unix::fs::MetadataExt;
        let metadata = std::fs::symlink_metadata(path).unwrap();
        (metadata.dev(), metadata.ino())
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn a_reboot_since_start_does_not_hold_removal() {
        let f = ManagedFixture::new("sha1", "2");
        json(invoke(&f, &["finish", "inspection"], None));
        record_other_device(&f, Some(OTHER_BOOT));
        let removed = json(invoke(
            &f,
            &["remove", "inspection", "--confirm-stopped"],
            None,
        ));
        assert_eq!(removed["outcome"], "removed");
        assert!(!f.allocation.destination.exists());
        assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 0);
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn a_new_device_in_the_same_boot_holds_removal() {
        let f = ManagedFixture::new("sha1", "2");
        json(invoke(&f, &["finish", "inspection"], None));
        record_other_device(&f, None);
        let held = invoke(&f, &["remove", "inspection", "--confirm-stopped"], None);
        assert!(!held.status.success(), "{held:?}");
        assert!(
            String::from_utf8_lossy(&held.stderr).contains("inspection incomplete: [Changed]"),
            "{held:?}"
        );
        assert!(f.allocation.destination.exists());
        assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 1);
    }
    #[cfg(target_os = "linux")]
    const OTHER_BOOT: &str = "00000000-0000-4000-8000-000000000001";
    /// What a removal that began in the boot of the start leaves behind when
    /// each device number is another one now, and, with `boot_id`, the boot too.
    #[cfg(target_os = "linux")]
    fn removal_on_other_device(f: &ManagedFixture, boot_id: Option<&str>) {
        rewrite_records(
            f,
            |identity| {
                if let Some(boot_id) = boot_id {
                    identity.boot_id = boot_id.into();
                }
                identity.directory.device += 1;
            },
            other_device,
        );
    }
    #[cfg(target_os = "linux")]
    fn other_device(record: &mut Record) {
        for folder in [
            &mut record.common,
            &mut record.parent,
            &mut record.private_parent,
        ] {
            folder.0 += 1;
        }
    }
    /// A removal that stopped after Git removed the folder, before or after
    /// the record of it, completes after a reboot that gave the file system
    /// another device number.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_reboot_since_removal_does_not_hold_its_completion() {
        for stage in ["after_native", "after_result"] {
            let f = stopped_at(stage, &[]);
            removal_on_other_device(&f, Some(OTHER_BOOT));
            let removed = json(invoke(
                &f,
                &["remove", "inspection", "--confirm-stopped"],
                None,
            ));
            assert_eq!(removed["outcome"], "removed", "{stage}");
            assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 0);
        }
    }
    /// The records show no reboot since the removal, or name another folder:
    /// another device in the same boot, another inode after a reboot, and a
    /// removal that began in a later boot than the start (its parent is not on
    /// the device of the start), whose own boot no record has.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_folder_that_a_reboot_does_not_explain_holds_the_completion() {
        type Change = fn(&ManagedFixture);
        let cases: [(&str, Change, &str); 4] = [
            (
                "same boot",
                |f| removal_on_other_device(f, None),
                PARENT_CHANGED,
            ),
            (
                "another parent",
                |f| {
                    removal_on_other_device(f, Some(OTHER_BOOT));
                    rewrite_records(f, |_| {}, |record| record.parent.1 += 1);
                },
                PARENT_CHANGED,
            ),
            (
                "another common folder",
                |f| {
                    removal_on_other_device(f, Some(OTHER_BOOT));
                    rewrite_records(f, |_| {}, |record| record.common.1 += 1);
                },
                COMMON_CHANGED,
            ),
            (
                "removal in a later boot",
                |f| {
                    removal_on_other_device(f, Some(OTHER_BOOT));
                    rewrite_records(f, |identity| identity.directory.device += 1, |_| {});
                },
                PARENT_CHANGED,
            ),
        ];
        for stage in ["after_native", "after_result"] {
            for (case, change, found) in &cases {
                let f = stopped_at(stage, &[]);
                change(&f);
                let held = invoke(&f, &["remove", "inspection", "--confirm-stopped"], None);
                assert!(!held.status.success(), "{stage} {case}: {held:?}");
                let stderr = String::from_utf8_lossy(&held.stderr);
                assert!(stderr.contains(found), "{stage} {case}: {stderr}");
                assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 1);
            }
        }
    }
    /// The folder that Git left half way, and the folder of a removed checkout
    /// on disk again, are known after a reboot, and refuse with another device
    /// in the same boot.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_folder_on_disk_again_is_known_after_a_reboot() {
        for options in PATHS {
            for retired in [false, true] {
                for boot_id in [Some(OTHER_BOOT), None] {
                    let case = format!("{options:?} {retired} {boot_id:?}");
                    let f = fixture();
                    json(invoke(&f, &["finish", "inspection"], None));
                    let mut confirmed = vec!["remove", "inspection", "--confirm-stopped"];
                    confirmed.extend(*options);
                    let path = &f.allocation.destination;
                    if retired {
                        json(invoke(&f, &confirmed, None));
                        std::fs::create_dir(path).unwrap();
                    } else {
                        stopped_half_way(&f, options, Left::GitFile);
                    }
                    removal_on_other_device(&f, boot_id);
                    let result = invoke(&f, &confirmed, None);
                    assert_eq!(
                        result.status.success(),
                        boot_id.is_some(),
                        "{case}: {result:?}"
                    );
                    assert_eq!(path.exists(), boot_id.is_none(), "{case}");
                    if !retired && boot_id.is_none() {
                        chmod(&path.join("tmp/gomod/m"), 0o755);
                    }
                }
            }
        }
    }
    /// A removal that began in a later boot than the start, and that Git
    /// stopped half way: it completes in the boot of the removal. On another
    /// device it refuses before the delete, as the proof after it would.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_half_way_removal_of_a_later_boot_deletes_only_what_it_can_record() {
        for moved in [false, true] {
            let f = fixture();
            json(invoke(&f, &["finish", "inspection"], None));
            stopped_half_way(&f, &[], Left::GitFile);
            rewrite_records(
                &f,
                |identity| {
                    identity.boot_id = OTHER_BOOT.into();
                    identity.directory.device += 2;
                },
                |record| {
                    if moved {
                        other_device(record);
                    }
                },
            );
            let path = &f.allocation.destination;
            let confirmed = ["remove", "inspection", "--confirm-stopped"];
            let result = invoke(&f, &confirmed, None);
            assert_eq!(result.status.success(), !moved, "{result:?}");
            assert_eq!(path.join("tmp/gomod/m/f").exists(), moved);
            if moved {
                let refused = refusal(result);
                assert_eq!(refused["reason_code"], "not_checkout", "{refused}");
                let reason = refused["reason"].as_str().unwrap();
                assert!(reason.contains(PARENT_CHANGED), "{refused}");
                chmod(&path.join("tmp/gomod/m"), 0o755);
            }
        }
    }
    /// The same command runs an interrupted `--discard` again after a reboot,
    /// and not with another device in the same boot.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_reboot_since_an_interrupted_discard_does_not_hold_it() {
        for boot_id in [Some(OTHER_BOOT), None] {
            let f = ManagedFixture::new("sha1", "2");
            json(invoke(&f, &["finish", "inspection"], None));
            let discard = ["remove", "inspection", "--confirm-stopped", "--discard"];
            let interrupted = invoke(&f, &discard, Some("after_intent"));
            assert!(!interrupted.status.success(), "{interrupted:?}");
            removal_on_other_device(&f, boot_id);
            let result = invoke(&f, &discard, None);
            assert_eq!(result.status.success(), boot_id.is_some(), "{result:?}");
            assert_eq!(f.allocation.destination.exists(), boot_id.is_none());
        }
    }
    #[test]
    #[cfg(not(target_os = "macos"))]
    fn an_unsupported_git_setting_is_named_with_its_file_and_the_way_out() {
        let f = ManagedFixture::new("sha1", "2");
        json(invoke(&f, &["finish", "inspection"], None));
        let config = |args: &[&str]| {
            let args: Vec<_> = args.iter().map(std::ffi::OsStr::new).collect();
            crate::inspection::fixture::git(&f.repo, &args);
        };
        config(&["config", "gc.auto", "0"]);
        let held = invoke(&f, &["remove", "inspection"], None);
        assert!(!held.status.success(), "{held:?}");
        let file = f
            .allocation
            .identity
            .as_ref()
            .unwrap()
            .common_git_dir
            .join("config");
        let stderr = String::from_utf8_lossy(&held.stderr);
        assert!(
            stderr.contains(&format!(
                "inspection incomplete: [UnsupportedConfig]; work does not support the Git \
                 setting gc.auto in {0}; remove it from that file (for example: git \
                 config --file {0} --unset-all gc.auto), then run the same command again",
                file.display()
            )),
            "{held:?}"
        );
        config(&["config", "--unset", "gc.auto"]);
        assert_eq!(
            json(invoke(&f, &["remove", "inspection"], None))["outcome"],
            "preview"
        );
    }
    /// A host whose global Git config turns rerere on: the repository turns it
    /// off, or Git writes rr-cache and MERGE_RR, and a fetch writes FETCH_HEAD.
    /// None of these holds work, and removal accepts each. A file of the
    /// private Git folder that holds removal is named, with the way out.
    #[test]
    #[cfg(not(target_os = "macos"))]
    fn files_that_git_writes_in_normal_use_do_not_hold_removal() {
        let f = ManagedFixture::new("sha1", "2");
        let path = &f.allocation.destination;
        let git = |cwd: &std::path::Path, args: &[&str]| {
            let args: Vec<_> = args.iter().map(std::ffi::OsStr::new).collect();
            crate::inspection::fixture::git(cwd, &args);
        };
        git(path, &["fetch", f.repo.to_str().unwrap(), "main"]);
        git(
            path,
            &[
                "-c",
                "rerere.enabled=true",
                "commit",
                "--allow-empty",
                "-m",
                "work",
            ],
        );
        let private = f
            .allocation
            .identity
            .as_ref()
            .unwrap()
            .private_git_dir
            .clone();
        assert!(private.join("FETCH_HEAD").is_file());
        assert_eq!(std::fs::read(private.join("MERGE_RR")).unwrap(), b"");
        assert!(f.repo.join(".git/rr-cache").is_dir());
        json(invoke(&f, &["finish", "inspection"], None));
        git(&f.repo, &["config", "rerere.enabled", "false"]);
        assert_eq!(
            json(invoke(&f, &["remove", "inspection"], None))["outcome"],
            "preview"
        );

        // MERGE_RR that names a conflict holds work.
        std::fs::write(private.join("MERGE_RR"), b"conflict\0tracked\0").unwrap();
        let held = invoke(&f, &["remove", "inspection"], None);
        assert!(!held.status.success(), "{held:?}");
        assert!(
            String::from_utf8_lossy(&held.stderr).contains(&format!(
                "unsupported private Git artifact {}: work does not know whether it holds \
                 work; inspect it, keep what you need, delete it, then run the same command \
                 again; capacity held",
                private.join("MERGE_RR").display()
            )),
            "{held:?}"
        );
        std::fs::write(private.join("MERGE_RR"), b"").unwrap();
        let removed = json(invoke(
            &f,
            &["remove", "inspection", "--confirm-stopped"],
            None,
        ));
        assert_eq!(removed["outcome"], "removed");
        assert!(!path.exists());
        assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 0);
    }
    #[test]
    #[cfg(not(target_os = "macos"))]
    fn a_hard_linked_file_is_named_with_the_way_out() {
        let f = ManagedFixture::new("sha1", "2");
        json(invoke(&f, &["finish", "inspection"], None));
        let build = f.allocation.destination.join("build");
        std::fs::create_dir(&build).unwrap();
        std::fs::write(build.join("a"), b"a").unwrap();
        std::fs::hard_link(build.join("a"), build.join("b")).unwrap();
        let held = invoke(&f, &["remove", "inspection"], None);
        assert!(!held.status.success(), "{held:?}");
        assert!(
            String::from_utf8_lossy(&held.stderr).contains(&format!(
                "inspection incomplete: [Hardlink]; the file {} has 2 hard links, and work \
                 removes no checkout with a hard-linked file; when it is build output, \
                 delete it or its build folder, then run the same command again",
                build.join("a").display()
            )),
            "{held:?}"
        );
        std::fs::remove_dir_all(&build).unwrap();
        assert_eq!(
            json(invoke(&f, &["remove", "inspection"], None))["outcome"],
            "preview"
        );
    }
    /// The configuration and request of a start of `task` in the store of `f`.
    fn start_of(f: &ManagedFixture, task: &str) -> (crate::config::Config, crate::allocate::Start) {
        let config = crate::config::Config {
            store_dir: Some(f.temp.path().join("authority")),
            trusted_registry: Some(f.temp.path().join("registry")),
            repositories: vec![f.repo.clone()],
            roots: vec![f.root.clone()],
            allocation: Some(crate::config::AllocationPolicy {
                repository_limit: 10,
                owner_limit: 10,
                floor_bytes: 0,
                warn_bytes: 0,
                capture_sink: None,
            }),
            ..Default::default()
        };
        let request = crate::allocate::Start {
            operation: Uuid::now_v7(),
            repository: Some(f.repo.clone()),
            root: Some(f.root.clone()),
            actor: Some("fixture".into()),
            owner: None,
            task: task.into(),
            branch: Some(task.into()),
            base: "HEAD".into(),
            reuse_branch: false,
            reset_branch: false,
            destination: None,
            refs: vec![],
        };
        (config, request)
    }
    /// The row of `task` in `work status`.
    fn status_of(f: &ManagedFixture, task: &str) -> serde_json::Value {
        let status = json(invoke(f, &["status", "--json"], None));
        status["checkouts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["task"] == task)
            .unwrap()
            .clone()
    }
    /// A start whose observation of its new checkout failed: the checkout is
    /// held in its folder, at the base commit, and was never ready.
    fn held_start(f: &ManagedFixture, task: &str) -> std::path::PathBuf {
        let (config, request) = start_of(f, task);
        // The source repository moves after the checkout is made, so the
        // observation of the new checkout fails and the start holds it.
        let held = crate::allocate::start_observed(&config, request, |at| {
            if at == "marker" {
                crate::inspection::fixture::git(
                    &f.repo,
                    &["commit", "--allow-empty", "-m", "moved"].map(std::ffi::OsStr::new),
                );
            }
        });
        assert!(held.is_err(), "{held:?}");
        let row = status_of(f, task);
        assert_eq!(row["state"], "held");
        std::path::PathBuf::from(row["path"].as_str().unwrap())
    }
    /// A checkout of `task` that was ready, and that a later start held: its
    /// folder was away during that start.
    fn held_ready(f: &ManagedFixture, task: &str) -> std::path::PathBuf {
        let (config, request) = start_of(f, task);
        let path = crate::allocate::start(&config, request)
            .unwrap()
            .destination;
        let away = f.temp.path().join("away");
        std::fs::rename(&path, &away).unwrap();
        let (config, request) = start_of(f, task);
        let held = crate::allocate::start(&config, request);
        assert!(held.is_err(), "{held:?}");
        std::fs::rename(&away, &path).unwrap();
        assert_eq!(status_of(f, task)["state"], "held");
        path
    }
    #[test]
    fn a_held_start_whose_checkout_holds_no_work_is_removed_and_released() {
        #[cfg(target_os = "macos")]
        let f = ManagedFixture::recovery("sha1", "2");
        #[cfg(not(target_os = "macos"))]
        let f = ManagedFixture::new("sha1", "2");
        let path = held_start(&f, "held");
        assert!(path.join(".git").is_file());
        assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 2);
        let git = |args: &[&str]| {
            crate::inspection::fixture::git(
                &path,
                &args.iter().map(std::ffi::OsStr::new).collect::<Vec<_>>(),
            )
        };
        let base = String::from_utf8(
            Command::new("git")
                .current_dir(&path)
                .args(["rev-parse", "HEAD"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap();
        let base = base.trim().to_owned();
        // Work of any kind keeps the folder and the charge.
        for work in ["untracked", "ignored", "changed", "commit"] {
            match work {
                "untracked" => std::fs::write(path.join("notes"), "notes\n").unwrap(),
                "ignored" => {
                    std::fs::create_dir(path.join("cache")).unwrap();
                    std::fs::write(path.join("cache/build"), "build\n").unwrap();
                }
                "changed" => std::fs::write(path.join("tracked"), "changed\n").unwrap(),
                _ => git(&["commit", "--allow-empty", "-m", "work"]),
            }
            for args in [
                &["remove", "held"][..],
                &["remove", "held", "--confirm-stopped"],
            ] {
                let held = invoke(&f, args, None);
                assert!(!held.status.success(), "{work}: {held:?}");
                assert!(
                    String::from_utf8_lossy(&held.stderr).contains("left the folder"),
                    "{work}: {held:?}"
                );
            }
            assert!(path.join(".git").is_file(), "{work}");
            assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 2);
            match work {
                "untracked" => std::fs::remove_file(path.join("notes")).unwrap(),
                "ignored" => std::fs::remove_dir_all(path.join("cache")).unwrap(),
                "changed" => git(&["checkout", "--", "tracked"]),
                _ => git(&["reset", "--hard", &base]),
            }
        }

        let preview = json(invoke(&f, &["remove", "held"], None));
        assert_eq!(preview["outcome"], "preview");
        assert_eq!(preview["charge_retained"], true);
        assert!(preview["next_action"]
            .as_str()
            .unwrap()
            .contains("holds no work"));
        assert!(path.join(".git").is_file());
        let released = json(invoke(&f, &["remove", "held", "--confirm-stopped"], None));
        assert_eq!(released["outcome"], "released");
        assert_eq!(released["charge_retained"], false);
        assert!(!path.exists());
        let listed = Command::new("git")
            .current_dir(&f.repo)
            .args(["worktree", "list", "--porcelain"])
            .output()
            .unwrap();
        assert!(!String::from_utf8_lossy(&listed.stdout).contains(path.to_str().unwrap()));
        let branch = Command::new("git")
            .current_dir(&f.repo)
            .args(["rev-parse", "refs/heads/held"])
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&branch.stdout).trim(), base);
        assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 1);
        let again = json(invoke(&f, &["remove", "held", "--confirm-stopped"], None));
        assert_eq!(again["outcome"], "released");
    }
    fn held_fixture() -> ManagedFixture {
        #[cfg(target_os = "macos")]
        return ManagedFixture::recovery("sha1", "2");
        #[cfg(not(target_os = "macos"))]
        ManagedFixture::new("sha1", "2")
    }
    /// A start held before `git worktree add`: the source repository moved at
    /// its intent, so Git never ran and the folder was never made.
    fn held_before_add(f: &ManagedFixture, task: &str) -> std::path::PathBuf {
        let (config, request) = start_of(f, task);
        let held = crate::allocate::start_observed(&config, request, |at| {
            if at == "intent" {
                crate::inspection::fixture::git(
                    &f.repo,
                    &["commit", "--allow-empty", "-m", "moved"].map(std::ffi::OsStr::new),
                );
            }
        });
        assert!(held.is_err(), "{held:?}");
        let row = status_of(f, task);
        assert_eq!(row["state"], "held");
        std::path::PathBuf::from(row["path"].as_str().unwrap())
    }
    fn charged(f: &ManagedFixture) -> u64 {
        json(invoke(f, &["status", "--json"], None))["charged"]
            .as_u64()
            .unwrap()
    }
    /// The empty folder of a held start, which Git does not list, is removed
    /// with rmdir and the start is released; a folder with a file keeps the
    /// refusal of before, and the file.
    #[test]
    fn a_held_start_whose_folder_is_empty_is_released() {
        let f = held_fixture();
        let path = held_before_add(&f, "empty");
        assert!(!path.exists());
        std::fs::create_dir(&path).unwrap();
        assert!(!git_lists(&f, &path));
        let before = charged(&f);

        std::fs::write(path.join("notes"), "work\n").unwrap();
        for args in [
            &["remove", "empty"][..],
            &["remove", "empty", "--confirm-stopped"],
        ] {
            let refused = refusal(invoke(&f, args, None));
            assert_eq!(
                refused["reason_code"], "not_checkout",
                "{args:?}: {refused}"
            );
        }
        assert_eq!(std::fs::read(path.join("notes")).unwrap(), b"work\n");
        assert_eq!(charged(&f), before);
        std::fs::remove_file(path.join("notes")).unwrap();

        let preview = json(invoke(&f, &["remove", "empty"], None));
        assert_eq!(preview["outcome"], "preview");
        assert_eq!(preview["charge_retained"], true);
        assert!(
            preview["next_action"]
                .as_str()
                .unwrap()
                .contains("its folder is empty and Git does not list it"),
            "{preview}"
        );
        assert!(path.is_dir());
        assert_eq!(charged(&f), before);
        let released = json(invoke(&f, &["remove", "empty", "--confirm-stopped"], None));
        assert_eq!(released["outcome"], "released", "{released}");
        assert_eq!(released["charge_retained"], false);
        assert!(!path.exists());
        assert_eq!(charged(&f), before - 1);
        assert_eq!(status_of(&f, "empty")["state"], "retired");
        let again = json(invoke(&f, &["remove", "empty", "--confirm-stopped"], None));
        assert_eq!(again["outcome"], "released");
    }
    fn branch_tip(f: &ManagedFixture, branch: &str) -> Option<String> {
        let found = Command::new("git")
            .current_dir(&f.repo)
            .args([
                "rev-parse",
                "--verify",
                "-q",
                &format!("refs/heads/{branch}"),
            ])
            .output()
            .unwrap();
        found
            .status
            .success()
            .then(|| String::from_utf8(found.stdout).unwrap().trim().to_owned())
    }
    /// --delete-branch applies to a held start at the base commit: the branch
    /// goes when a remote-tracking ref holds the base commit, and stays with
    /// its reason when none does.
    #[test]
    fn delete_branch_applies_to_a_held_start() {
        let f = held_fixture();
        f.git(&["update-ref", "refs/remotes/origin/main", "HEAD"].map(std::ffi::OsStr::new));
        let on_remote = held_start(&f, "pushed");
        let base = branch_tip(&f, "pushed").unwrap();
        // The base of the next start, the commit that moved, is on no
        // remote-tracking ref.
        let local = held_start(&f, "local");
        let local_base = branch_tip(&f, "local").unwrap();
        assert_ne!(base, local_base);
        let before = charged(&f);

        let preview = json(invoke(&f, &["remove", "pushed", "--delete-branch"], None));
        assert_eq!(preview["outcome"], "preview");
        assert!(preview.get("branch").is_none(), "{preview}");
        assert_eq!(branch_tip(&f, "pushed").as_deref(), Some(base.as_str()));
        let released = json(invoke(
            &f,
            &["remove", "pushed", "--confirm-stopped", "--delete-branch"],
            None,
        ));
        assert_eq!(released["outcome"], "released", "{released}");
        assert_eq!(
            released["branch"],
            serde_json::json!({"name": "pushed", "deleted": true})
        );
        assert!(!on_remote.exists());
        assert_eq!(branch_tip(&f, "pushed"), None);
        assert_eq!(charged(&f), before - 1);

        let released = json(invoke(
            &f,
            &["remove", "local", "--confirm-stopped", "--delete-branch"],
            None,
        ));
        assert_eq!(released["outcome"], "released", "{released}");
        assert_eq!(released["branch"]["name"], "local");
        assert_eq!(released["branch"]["deleted"], false);
        assert!(released["branch"]["reason"]
            .as_str()
            .unwrap()
            .contains("no remote-tracking ref holds; the branch stays"));
        assert!(!local.exists());
        assert_eq!(
            branch_tip(&f, "local").as_deref(),
            Some(local_base.as_str())
        );
        assert_eq!(charged(&f), before - 2);
    }
    /// A --reuse-branch start of a branch that another worktree has checked
    /// out fails at `git worktree add` and holds. --delete-branch on its
    /// release keeps the branch, even when a remote-tracking ref holds its
    /// tip, and the other worktree stays on it.
    #[test]
    fn delete_branch_keeps_a_branch_that_another_worktree_has_checked_out() {
        let f = held_fixture();
        f.git(&["update-ref", "refs/remotes/origin/main", "HEAD"].map(std::ffi::OsStr::new));
        let mine = f.temp.path().join("mine");
        crate::inspection::fixture::git(
            &f.repo,
            &[
                "worktree".as_ref(),
                "add".as_ref(),
                "-b".as_ref(),
                "feat".as_ref(),
                mine.as_os_str(),
            ],
        );
        let tip = branch_tip(&f, "feat").unwrap();
        let (config, mut request) = start_of(&f, "feat");
        request.reuse_branch = true;
        let held = crate::allocate::start(&config, request);
        assert!(held.is_err(), "{held:?}");
        assert_eq!(status_of(&f, "feat")["state"], "held");
        let before = charged(&f);

        let released = json(invoke(
            &f,
            &["remove", "feat", "--confirm-stopped", "--delete-branch"],
            None,
        ));
        assert_eq!(released["outcome"], "released", "{released}");
        assert_eq!(released["branch"]["name"], "feat");
        assert_eq!(released["branch"]["deleted"], false);
        assert_eq!(
            released["branch"]["reason"],
            "another worktree has the branch checked out; the branch stays"
        );
        assert_eq!(branch_tip(&f, "feat").as_deref(), Some(tip.as_str()));
        let head = Command::new("git")
            .current_dir(&mine)
            .args(["rev-parse", "--symbolic-full-name", "HEAD"])
            .output()
            .unwrap();
        assert_eq!(head.stdout, b"refs/heads/feat\n", "{head:?}");
        assert_eq!(charged(&f), before - 1);
    }
    /// --discard and --no-preserve do not apply to a held start: each refuses,
    /// and the folder and the charge stay.
    #[test]
    fn discard_and_no_preserve_refuse_a_held_start() {
        let f = held_fixture();
        let path = held_start(&f, "held");
        let before = charged(&f);
        for args in [
            &["remove", "held", "--discard"][..],
            &["remove", "held", "--confirm-stopped", "--discard"],
            &["remove", "held", "--no-preserve"],
            &["remove", "held", "--confirm-stopped", "--no-preserve"],
            &[
                "remove",
                "held",
                "--confirm-stopped",
                "--no-preserve",
                "--delete-branch",
            ],
        ] {
            let refused = invoke(&f, args, None);
            assert!(!refused.status.success(), "{args:?}: {refused:?}");
            assert!(
                String::from_utf8_lossy(&refused.stderr)
                    .contains("--discard and --no-preserve do not apply to a held start"),
                "{args:?}: {refused:?}"
            );
        }
        assert!(path.join(".git").is_file());
        assert_eq!(charged(&f), before);
        assert_eq!(status_of(&f, "held")["state"], "held");
    }
    /// The JSON line of a refusal.
    #[track_caller]
    fn refusal(output: Output) -> serde_json::Value {
        assert!(!output.status.success(), "{output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        serde_json::from_str(
            stdout
                .lines()
                .find(|line| line.starts_with('{'))
                .expect("JSON refusal"),
        )
        .unwrap()
    }
    /// Each file, folder and link below `dir`, with its bytes.
    fn tree(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut found = BTreeMap::new();
        let mut folders = vec![dir.to_path_buf()];
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(&folder).unwrap() {
                let path = entry.unwrap().path();
                let kind = std::fs::symlink_metadata(&path).unwrap().file_type();
                let bytes = if kind.is_dir() {
                    folders.push(path.clone());
                    b"/".to_vec()
                } else if kind.is_symlink() {
                    std::fs::read_link(&path)
                        .unwrap()
                        .as_os_str()
                        .as_bytes()
                        .to_vec()
                } else {
                    std::fs::read(&path).unwrap()
                };
                found.insert(path, bytes);
            }
        }
        found
    }
    /// How the folder of a checkout stops being its checkout.
    #[derive(Clone, Copy, Debug)]
    enum Lost {
        /// Its `.git` file is gone, and the root above it is a Git repository.
        Gone,
        /// Its `.git` names the private Git folder of another checkout of the
        /// same repository.
        Other,
    }
    fn lose(f: &ManagedFixture, path: &Path, lost: Lost) {
        let git = |cwd: &Path, args: &[&str]| {
            crate::inspection::fixture::git(
                cwd,
                &args.iter().map(std::ffi::OsStr::new).collect::<Vec<_>>(),
            )
        };
        std::fs::remove_file(path.join(".git")).unwrap();
        match lost {
            Lost::Gone => {
                git(&f.root, &["init", "-q"]);
                // No automatic maintenance: a detached one holds
                // objects/maintenance.lock after the commit returns, and the
                // snapshot of the root would see it come and go.
                git(
                    &f.root,
                    &[
                        "-c",
                        "maintenance.auto=false",
                        "commit",
                        "-q",
                        "--allow-empty",
                        "-m",
                        "home",
                    ],
                );
            }
            Lost::Other => {
                let other = f.temp.path().join("other");
                git(
                    &f.repo,
                    &[
                        "worktree",
                        "add",
                        "-q",
                        "-b",
                        "other",
                        other.to_str().unwrap(),
                    ],
                );
                let private = Command::new("git")
                    .current_dir(&other)
                    .args(["rev-parse", "--absolute-git-dir"])
                    .output()
                    .unwrap();
                assert!(private.status.success(), "{private:?}");
                let private = String::from_utf8(private.stdout).unwrap();
                std::fs::write(path.join(".git"), format!("gitdir: {private}")).unwrap();
            }
        }
    }
    /// Each of `commands` refuses with `not_checkout` for the folder `path`,
    /// and no file of the root, the repository or another checkout changes.
    #[track_caller]
    fn refuses_not_checkout(f: &ManagedFixture, path: &Path, commands: &[&[&str]], lost: Lost) {
        let kept = || {
            let mut kept = tree(&f.root);
            kept.extend(tree(&f.repo));
            if f.temp.path().join("other").exists() {
                kept.extend(tree(&f.temp.path().join("other")));
            }
            kept
        };
        let before = kept();
        let charged = json(invoke(f, &["status", "--json"], None))["charged"].clone();
        for args in commands {
            let refused = refusal(invoke(f, args, None));
            assert_eq!(
                refused["reason_code"], "not_checkout",
                "{lost:?} {args:?}: {refused}"
            );
            let reason = refused["reason"].as_str().unwrap();
            assert!(
                reason.contains(&format!(
                    "the folder {} is not the checkout of this store (",
                    path.display()
                )) && reason.contains("); work deletes nothing in it; capacity held"),
                "{lost:?} {args:?}: {reason}"
            );
            assert_eq!(refused["retry"], false);
        }
        assert!(before == kept(), "{lost:?}: a file changed");
        assert!(path.join("notes").is_file(), "{lost:?}");
        assert_eq!(
            json(invoke(f, &["status", "--json"], None))["charged"],
            charged
        );
    }
    /// The Linux inspection path: a finished checkout whose folder is not its
    /// checkout refuses before the first collection, and its files stay.
    #[test]
    #[cfg(not(target_os = "macos"))]
    fn the_linux_path_refuses_a_folder_that_is_not_the_checkout() {
        for lost in [Lost::Gone, Lost::Other] {
            let f = ManagedFixture::new("sha1", "2");
            json(invoke(&f, &["finish", "inspection"], None));
            let path = f.allocation.destination.clone();
            std::fs::write(path.join("notes"), "work\n").unwrap();
            lose(&f, &path, lost);
            refuses_not_checkout(
                &f,
                &path,
                &[
                    &["remove", "inspection"],
                    &["remove", "inspection", "--confirm-stopped"],
                ],
                lost,
            );
        }
    }
    /// The path of `--discard` (the path of simple.rs): no `git status` answers
    /// for the folder, and nothing is deleted.
    #[test]
    fn the_discard_path_refuses_a_folder_that_is_not_the_checkout() {
        for lost in [Lost::Gone, Lost::Other] {
            #[cfg(target_os = "macos")]
            let f = ManagedFixture::recovery("sha1", "2");
            #[cfg(not(target_os = "macos"))]
            let f = ManagedFixture::new("sha1", "2");
            json(invoke(&f, &["finish", "inspection"], None));
            let path = f.allocation.destination.clone();
            std::fs::write(path.join("notes"), "work\n").unwrap();
            lose(&f, &path, lost);
            // On macOS a removal without --discard takes this path too.
            let commands: &[&[&str]] = &[
                &["remove", "inspection", "--discard"],
                &["remove", "inspection", "--confirm-stopped", "--discard"],
                #[cfg(target_os = "macos")]
                &["remove", "inspection"],
                #[cfg(target_os = "macos")]
                &["remove", "inspection", "--confirm-stopped"],
            ];
            refuses_not_checkout(&f, &path, commands, lost);
        }
    }
    /// The release of a held checkout: a held start whose folder is not its
    /// checkout keeps its folder and its charge.
    #[test]
    fn the_release_of_a_held_checkout_refuses_a_folder_that_is_not_the_checkout() {
        for lost in [Lost::Gone, Lost::Other] {
            #[cfg(target_os = "macos")]
            let f = ManagedFixture::recovery("sha1", "2");
            #[cfg(not(target_os = "macos"))]
            let f = ManagedFixture::new("sha1", "2");
            let path = held_start(&f, "held");
            std::fs::write(path.join("notes"), "work\n").unwrap();
            lose(&f, &path, lost);
            refuses_not_checkout(
                &f,
                &path,
                &[
                    &["remove", "held"],
                    &["remove", "held", "--confirm-stopped"],
                ],
                lost,
            );
        }
    }
    /// Git that removal runs in a destination, and the inspection of the
    /// destination, never answer for a repository above the folder.
    #[test]
    fn git_in_a_destination_stops_at_the_folder() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path();
        crate::inspection::fixture::git(home, &["init", "-q"].map(std::ffi::OsStr::new));
        let folder = home.join("state");
        std::fs::create_dir(&folder).unwrap();
        let invocation = crate::git::GitInvocation::new(None, None);
        let top = |cwd: &Path| {
            simple::run(
                &invocation,
                Some(cwd),
                "git rev-parse",
                &["rev-parse", "--show-toplevel"],
            )
            .unwrap()
        };
        assert!(top(home).status.success());
        let output = top(&folder);
        assert!(!output.status.success(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("not a git repository"),
            "{output:?}"
        );
        let unbounded =
            crate::identity::CheckoutIdentity::inspect_with_git(&invocation, &folder).unwrap_err();
        assert_eq!(unbounded.to_string(), "not a worktree root");
        let bounded =
            crate::identity::CheckoutIdentity::inspect_folder_with_git(&invocation, &folder)
                .unwrap_err();
        assert!(
            bounded.to_string().contains("not a git repository"),
            "{bounded}"
        );
    }
    /// Whether the repository of `f` lists a worktree at `path`.
    fn git_lists(f: &ManagedFixture, path: &Path) -> bool {
        let listed = Command::new("git")
            .current_dir(&f.repo)
            .args(["worktree", "list", "--porcelain"])
            .output()
            .unwrap();
        assert!(listed.status.success(), "{listed:?}");
        String::from_utf8_lossy(&listed.stdout).contains(path.to_str().unwrap())
    }
    /// A finished checkout that ignores build/ and __pycache__/.
    #[cfg(not(target_os = "macos"))]
    fn ignoring_build_output() -> ManagedFixture {
        let f = ManagedFixture::new("sha1", "2");
        let path = &f.allocation.destination;
        std::fs::write(path.join(".gitignore"), "cache/\nbuild/\n__pycache__/\n").unwrap();
        f.git(&["commit", "-q", "-am", "ignore build output"].map(std::ffi::OsStr::new));
        json(invoke(&f, &["finish", "inspection"], None));
        f
    }
    /// The caller says that ignored files are not work: hard-linked build
    /// output and other ignored files go with the checkout. Without the
    /// option each refusal of today stays.
    #[test]
    #[cfg(not(target_os = "macos"))]
    fn delete_ignored_removes_hard_linked_and_ignored_build_output() {
        let f = ignoring_build_output();
        let path = f.allocation.destination.clone();
        let build = path.join("build");
        std::fs::create_dir(&build).unwrap();
        std::fs::write(build.join("a"), b"a").unwrap();
        std::fs::hard_link(build.join("a"), build.join("b")).unwrap();
        std::fs::create_dir(path.join("__pycache__")).unwrap();
        std::fs::write(path.join("__pycache__/m.pyc"), b"pyc").unwrap();

        let hardlink = refusal(invoke(&f, &["remove", "inspection"], None));
        assert_eq!(
            hardlink["reason_code"], "inspection_incomplete",
            "{hardlink}"
        );
        assert!(
            hardlink["reason"].as_str().unwrap().contains("[Hardlink]"),
            "{hardlink}"
        );
        std::fs::remove_file(build.join("b")).unwrap();
        let dirty = refusal(invoke(
            &f,
            &["remove", "inspection", "--confirm-stopped"],
            None,
        ));
        assert_eq!(dirty["reason_code"], "dirty", "{dirty}");
        assert!(
            dirty["reason"]
                .as_str()
                .unwrap()
                .contains("dirty, untracked or ignored content"),
            "{dirty}"
        );
        std::fs::hard_link(build.join("a"), build.join("b")).unwrap();
        assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 1);

        let preview = json(invoke(
            &f,
            &["remove", "inspection", "--delete-ignored"],
            None,
        ));
        assert_eq!(preview["outcome"], "preview");
        assert_eq!(preview["charge_retained"], true);
        assert_eq!(
            preview["ignored_files"],
            serde_json::json!(["__pycache__/", "build/"])
        );
        assert!(preview["next_action"]
            .as_str()
            .unwrap()
            .ends_with("repeat with --confirm-stopped --delete-ignored"));
        assert!(build.join("b").is_file());
        let removed = json(invoke(
            &f,
            &[
                "remove",
                "inspection",
                "--confirm-stopped",
                "--delete-ignored",
            ],
            None,
        ));
        assert_eq!(removed["outcome"], "removed");
        assert_eq!(removed["charge_retained"], false);
        assert_eq!(
            removed["ignored_files"],
            serde_json::json!(["__pycache__/", "build/"])
        );
        assert!(!path.exists());
        assert!(!git_lists(&f, &path));
        assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 0);
    }
    /// With the option, Git's own check still refuses a modified and an
    /// untracked file, and names it; with `--discard` the option adds nothing.
    #[test]
    #[cfg(not(target_os = "macos"))]
    fn delete_ignored_refuses_modified_and_untracked_files() {
        for (work, file) in [("modified", "tracked"), ("untracked", "notes")] {
            let f = ignoring_build_output();
            let path = f.allocation.destination.join(file);
            std::fs::write(&path, "work\n").unwrap();
            for args in [
                &["remove", "inspection", "--delete-ignored"][..],
                &[
                    "remove",
                    "inspection",
                    "--confirm-stopped",
                    "--delete-ignored",
                ],
            ] {
                let dirty = refusal(invoke(&f, args, None));
                assert_eq!(dirty["reason_code"], "dirty", "{work}: {dirty}");
                assert!(
                    dirty["reason"].as_str().unwrap().contains(&format!(
                        "checkout has modified or untracked files: {file};"
                    )),
                    "{work}: {dirty}"
                );
            }
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "work\n");
            assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 1);
            let discard = json(invoke(
                &f,
                &["remove", "inspection", "--discard", "--delete-ignored"],
                None,
            ));
            assert_eq!(discard["outcome"], "preview");
            let kind = if work == "modified" {
                "tracked"
            } else {
                "untracked"
            };
            assert_eq!(discard["discarded"][kind]["paths"][0], file, "{discard}");
            assert!(discard.get("unpreserved_commits").is_none(), "{discard}");
        }
    }
    /// The path of the option checks the private Git folder: a MERGE_RR that
    /// names a conflict refuses with `private_git`, an empty one is accepted.
    #[test]
    #[cfg(not(target_os = "macos"))]
    fn delete_ignored_checks_the_private_git_folder() {
        let f = ignoring_build_output();
        let private = f
            .allocation
            .identity
            .as_ref()
            .unwrap()
            .private_git_dir
            .clone();
        std::fs::write(private.join("MERGE_RR"), b"conflict\0tracked\0").unwrap();
        for args in [
            &["remove", "inspection", "--delete-ignored"][..],
            &[
                "remove",
                "inspection",
                "--confirm-stopped",
                "--delete-ignored",
            ],
        ] {
            let held = refusal(invoke(&f, args, None));
            assert_eq!(held["reason_code"], "private_git", "{held}");
            assert!(
                held["reason"].as_str().unwrap().contains(&format!(
                    "unsupported private Git artifact {}:",
                    private.join("MERGE_RR").display()
                )),
                "{held}"
            );
        }
        assert!(f.allocation.destination.exists());
        std::fs::write(private.join("MERGE_RR"), b"").unwrap();
        let removed = json(invoke(
            &f,
            &[
                "remove",
                "inspection",
                "--confirm-stopped",
                "--delete-ignored",
            ],
            None,
        ));
        assert_eq!(removed["outcome"], "removed");
        assert!(!f.allocation.destination.exists());
        assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 0);
    }
    /// A commit that only the private reflog names is lost with the private
    /// Git folder: the preview and the report name it.
    #[test]
    #[cfg(not(target_os = "macos"))]
    fn delete_ignored_lists_the_commits_that_only_the_private_reflog_names() {
        let f = ManagedFixture::new("sha1", "2");
        let git = |args: &[&str]| f.git(&args.iter().map(std::ffi::OsStr::new).collect::<Vec<_>>());
        let head = || {
            let output = Command::new("git")
                .current_dir(&f.allocation.destination)
                .args(["rev-parse", "HEAD"])
                .output()
                .unwrap();
            String::from_utf8(output.stdout).unwrap().trim().to_owned()
        };
        git(&["commit", "-q", "--allow-empty", "-m", "first"]);
        let first = head();
        git(&["commit", "-q", "--amend", "--allow-empty", "-m", "amended"]);
        let amended = head();
        assert_ne!(first, amended);
        json(invoke(&f, &["finish", "inspection"], None));
        let preview = json(invoke(
            &f,
            &["remove", "inspection", "--delete-ignored"],
            None,
        ));
        assert_eq!(preview["unpreserved_commits"], serde_json::json!([first]));
        assert!(preview["preserved_refs"][0]
            .as_str()
            .unwrap()
            .ends_with(&amended));
        let removed = json(invoke(
            &f,
            &[
                "remove",
                "inspection",
                "--confirm-stopped",
                "--delete-ignored",
            ],
            None,
        ));
        assert_eq!(removed["outcome"], "removed");
        assert_eq!(removed["unpreserved_commits"], serde_json::json!([first]));
    }
    /// An interrupted removal with the option continues only with it.
    #[test]
    #[cfg(not(target_os = "macos"))]
    fn interrupted_delete_ignored_completes_only_with_the_same_options() {
        let f = ManagedFixture::new("sha1", "2");
        let cache = f.allocation.destination.join("cache");
        std::fs::create_dir(&cache).unwrap();
        std::fs::write(cache.join("build"), "build\n").unwrap();
        json(invoke(&f, &["finish", "inspection"], None));
        let option = [
            "remove",
            "inspection",
            "--confirm-stopped",
            "--delete-ignored",
        ];
        let interrupted = invoke(&f, &option, Some("after_intent"));
        assert!(!interrupted.status.success(), "{interrupted:?}");
        assert!(cache.join("build").is_file());
        let plain = refusal(invoke(
            &f,
            &["remove", "inspection", "--confirm-stopped"],
            None,
        ));
        assert!(
            plain["reason"]
                .as_str()
                .unwrap()
                .contains("the interrupted removal was recorded with --delete-ignored"),
            "{plain}"
        );
        assert!(cache.join("build").is_file());
        assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 1);
        let removed = json(invoke(&f, &option, None));
        assert_eq!(removed["outcome"], "removed");
        assert_eq!(removed["ignored_files"], serde_json::json!(["cache/"]));
        assert!(!f.allocation.destination.exists());
        assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 0);
    }
    fn chmod(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(path).unwrap().mode() & 0o7777
    }
    /// An ignored `cache/` of `checkout` like a Go module cache: 5 folders with
    /// mode 0555 and files with mode 0444, and a link to `outside`, a folder
    /// with mode 0555 out of the checkout.
    fn read_only_cache(checkout: &Path, outside: &Path) {
        let folders = [
            "cache",
            "cache/gomod",
            "cache/gomod/m",
            "cache/gomod/m/sub",
            "cache/gomod/n",
        ];
        for folder in folders {
            std::fs::create_dir(checkout.join(folder)).unwrap();
        }
        for file in ["cache/gomod/m/sub/f.go", "cache/gomod/n/g.go"] {
            std::fs::write(checkout.join(file), "package m\n").unwrap();
            chmod(&checkout.join(file), 0o444);
        }
        std::fs::create_dir(outside).unwrap();
        chmod(outside, 0o555);
        std::os::unix::fs::symlink(outside, checkout.join("cache/outside")).unwrap();
        for folder in folders.iter().rev() {
            chmod(&checkout.join(folder), 0o555);
        }
    }
    /// Each path of removal gives the read-only folders of the checkout the
    /// write bit before Git removes it, so Git removes it whole; the report
    /// counts them, and a folder out of the checkout keeps its mode.
    #[test]
    fn a_read_only_folder_gets_the_write_bit_on_each_path() {
        let paths: &[&[&str]] = &[
            &["--discard"],
            #[cfg(not(target_os = "macos"))]
            &["--delete-ignored"],
            #[cfg(target_os = "macos")]
            &[],
        ];
        for options in paths {
            #[cfg(target_os = "macos")]
            let f = ManagedFixture::recovery("sha1", "2");
            #[cfg(not(target_os = "macos"))]
            let f = ManagedFixture::new("sha1", "2");
            json(invoke(&f, &["finish", "inspection"], None));
            let path = f.allocation.destination.clone();
            let outside = f.temp.path().join("outside");
            read_only_cache(&path, &outside);
            let mut preview = vec!["remove", "inspection"];
            preview.extend(*options);
            let shown = json(invoke(&f, &preview, None));
            assert_eq!(shown["outcome"], "preview", "{options:?}");
            assert!(shown.get("made_writable").is_none(), "{options:?}: {shown}");
            assert_eq!(mode_of(&path.join("cache/gomod")), 0o555, "{options:?}");
            let mut confirmed = preview.clone();
            confirmed.push("--confirm-stopped");
            let removed = json(invoke(&f, &confirmed, None));
            assert_eq!(removed["outcome"], "removed", "{options:?}");
            assert_eq!(removed["made_writable"], 5, "{options:?}: {removed}");
            assert!(!path.exists(), "{options:?}");
            assert!(!git_lists(&f, &path), "{options:?}");
            assert_eq!(mode_of(&outside), 0o555, "{options:?}");
            assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 0);
        }
    }
    /// The Linux inspection path: a tracked folder with no write bit.
    #[test]
    #[cfg(not(target_os = "macos"))]
    fn the_linux_path_gives_a_read_only_tracked_folder_the_write_bit() {
        let f = ManagedFixture::new("sha1", "2");
        let path = f.allocation.destination.clone();
        std::fs::create_dir(path.join("docs")).unwrap();
        std::fs::write(path.join("docs/a"), "a\n").unwrap();
        f.git(&["add", "docs"].map(std::ffi::OsStr::new));
        f.git(&["commit", "-q", "-m", "docs"].map(std::ffi::OsStr::new));
        json(invoke(&f, &["finish", "inspection"], None));
        chmod(&path.join("docs"), 0o555);
        assert!(json(invoke(&f, &["remove", "inspection"], None))
            .get("made_writable")
            .is_none());
        let removed = json(invoke(
            &f,
            &["remove", "inspection", "--confirm-stopped"],
            None,
        ));
        assert_eq!(removed["outcome"], "removed");
        assert_eq!(removed["made_writable"], 1, "{removed}");
        assert!(!path.exists());
        assert!(!git_lists(&f, &path));
        assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 0);
    }
    /// On the Linux path the walk runs before the intent, which allows no
    /// replay: a folder that it refuses leaves no intent, so the same command
    /// can run again. At the intent, the folder has the write bit already.
    #[test]
    #[cfg(not(target_os = "macos"))]
    fn the_linux_path_gives_the_write_bit_before_its_intent() {
        let f = ManagedFixture::new("sha1", "2");
        let path = f.allocation.destination.clone();
        std::fs::create_dir(path.join("docs")).unwrap();
        std::fs::write(path.join("docs/a"), "a\n").unwrap();
        f.git(&["add", "docs"].map(std::ffi::OsStr::new));
        f.git(&["commit", "-q", "-m", "docs"].map(std::ffi::OsStr::new));
        json(invoke(&f, &["finish", "inspection"], None));
        chmod(&path.join("docs"), 0o555);
        let interrupted = invoke(
            &f,
            &["remove", "inspection", "--confirm-stopped"],
            Some("after_intent"),
        );
        assert!(!interrupted.status.success(), "{interrupted:?}");
        assert_eq!(mode_of(&path.join("docs")), 0o755);
        assert!(path.join(".git").is_file());
    }
    /// The release of a held checkout that was ready once.
    #[test]
    fn the_release_of_a_held_checkout_gives_a_read_only_folder_the_write_bit() {
        #[cfg(target_os = "macos")]
        let f = ManagedFixture::recovery("sha1", "2");
        #[cfg(not(target_os = "macos"))]
        let f = ManagedFixture::new("sha1", "2");
        let path = held_ready(&f, "ready");
        let outside = f.temp.path().join("outside");
        read_only_cache(&path, &outside);
        let preview = json(invoke(&f, &["remove", "ready"], None));
        assert_eq!(preview["outcome"], "preview");
        assert_eq!(preview["ignored_files"], serde_json::json!(["cache/"]));
        let released = json(invoke(&f, &["remove", "ready", "--confirm-stopped"], None));
        assert_eq!(released["outcome"], "released");
        assert_eq!(released["made_writable"], 5, "{released}");
        assert!(!path.exists());
        assert_eq!(mode_of(&outside), 0o555);
        assert_eq!(status_of(&f, "ready")["state"], "retired");
    }
    /// A folder that work cannot open refuses with its path before Git runs,
    /// and the checkout and its charge stay; the same command then completes.
    #[test]
    fn a_folder_that_work_cannot_open_refuses_with_its_path() {
        if rustix::process::geteuid().is_root() {
            return;
        }
        #[cfg(target_os = "macos")]
        let f = ManagedFixture::recovery("sha1", "2");
        #[cfg(not(target_os = "macos"))]
        let f = ManagedFixture::new("sha1", "2");
        json(invoke(&f, &["finish", "inspection"], None));
        let path = f.allocation.destination.clone();
        std::fs::create_dir_all(path.join("cache/closed")).unwrap();
        chmod(&path.join("cache/closed"), 0o000);
        let confirmed = ["remove", "inspection", "--confirm-stopped", "--discard"];
        let refused = refusal(invoke(&f, &confirmed, None));
        let reason = refused["reason"].as_str().unwrap();
        assert!(
            reason.contains(&format!(
                "work cannot open the folder {} (",
                path.join("cache/closed").display()
            )),
            "{refused}"
        );
        assert_eq!(refused["reason_code"], "held", "{refused}");
        assert!(path.join(".git").is_file());
        assert!(git_lists(&f, &path));
        assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 1);
        chmod(&path.join("cache/closed"), 0o500);
        let removed = json(invoke(&f, &confirmed, None));
        assert_eq!(removed["outcome"], "removed");
        assert_eq!(removed["made_writable"], 1, "{removed}");
        assert!(!path.exists());
        assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 0);
    }
    /// How the folder is left where Git stopped half way.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Left {
        /// By `git worktree remove` on a folder with no write bit: which
        /// entries Git deleted before it stopped, `.git` among them, depends
        /// on the order in which the file system lists them.
        ByGit,
        /// By hand, as Git leaves it when it lists `.git` late: the
        /// registration is gone and the `.git` file stays.
        GitFile,
        /// By hand, as Git leaves it when it lists `.git` early: the
        /// registration and the `.git` file are gone.
        NoGit,
    }
    const LEFT: [Left; 3] = [Left::ByGit, Left::GitFile, Left::NoGit];
    /// The registration that the `.git` file of the folder `path` names.
    fn named_registration(path: &Path) -> PathBuf {
        let text = std::fs::read_to_string(path.join(".git")).unwrap();
        PathBuf::from(
            text.trim_end_matches('\n')
                .strip_prefix("gitdir: ")
                .unwrap(),
        )
    }
    /// A removal that Git stopped half way, as `git worktree remove` does on
    /// a folder with no write bit: the record has the intent of the removal
    /// that `options` give, Git lists the folder no more, and the folder is
    /// there, as `left` says, with the read-only `tmp/gomod/m` and its file.
    fn stopped_half_way(f: &ManagedFixture, options: &[&str], left: Left) {
        let mut args = vec!["remove", "inspection", "--confirm-stopped"];
        args.extend(options);
        let interrupted = invoke(f, &args, Some("after_intent"));
        assert!(!interrupted.status.success(), "{interrupted:?}");
        let path = &f.allocation.destination;
        std::fs::create_dir_all(path.join("tmp/gomod/m")).unwrap();
        std::fs::write(path.join("tmp/gomod/m/f"), "x").unwrap();
        chmod(&path.join("tmp/gomod/m"), 0o555);
        if left == Left::ByGit {
            let git = Command::new("git")
                .current_dir(&f.repo)
                .args(["worktree", "remove", "--force"])
                .arg(path)
                .output()
                .unwrap();
            assert!(!git.status.success(), "{git:?}");
        } else {
            // Git deletes the files of the folder, then the registration.
            std::fs::remove_dir_all(named_registration(path)).unwrap();
            if left == Left::NoGit {
                std::fs::remove_file(path.join(".git")).unwrap();
            }
        }
        assert!(path.join("tmp/gomod/m/f").is_file());
        assert!(!git_lists(f, path));
    }
    /// The `leftover` of the folder `dir` as it is on disk: each entry by name,
    /// a folder before what it holds. Git stops at the first entry that it
    /// cannot delete, and which other entries it deleted before depends on the
    /// order in which the file system lists them.
    fn on_disk(dir: &Path) -> serde_json::Value {
        fn walk(dir: &Path, relative: &Path, paths: &mut Vec<String>) {
            let mut names: Vec<_> = std::fs::read_dir(dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            names.sort();
            for name in names {
                let child = relative.join(&name);
                let folder = std::fs::symlink_metadata(dir.join(&name)).unwrap().is_dir();
                let mut shown = child.to_string_lossy().into_owned();
                if folder {
                    shown.push('/');
                }
                paths.push(shown);
                if folder {
                    walk(&dir.join(&name), &child, paths);
                }
            }
        }
        let mut paths = Vec::new();
        walk(dir, Path::new(""), &mut paths);
        assert!(paths.len() <= 10, "{paths:?}");
        serde_json::json!({"count": paths.len(), "paths": paths})
    }
    /// The options of each path of removal: the Linux inspection, and the
    /// path of simple.rs (`--discard`, and on macOS each removal).
    const PATHS: &[&[&str]] = &[&[], &["--discard"]];
    fn fixture() -> ManagedFixture {
        #[cfg(target_os = "macos")]
        let f = ManagedFixture::recovery("sha1", "2");
        #[cfg(not(target_os = "macos"))]
        let f = ManagedFixture::new("sha1", "2");
        f
    }
    /// The same command completes a removal that Git stopped half way, with
    /// the `.git` file of the deleted registration left or gone: the preview
    /// lists the rest in `leftover`, `.git` as each other entry, and the
    /// confirmed removal deletes it and records the removal.
    #[test]
    fn a_removal_that_git_stopped_half_way_completes() {
        for options in PATHS {
            for left in LEFT {
                let case = format!("{options:?} {left:?}");
                let f = fixture();
                json(invoke(&f, &["finish", "inspection"], None));
                stopped_half_way(&f, options, left);
                let path = f.allocation.destination.clone();
                let mut preview = vec!["remove", "inspection"];
                preview.extend(*options);
                let shown = json(invoke(&f, &preview, None));
                assert_eq!(shown["outcome"], "preview", "{case}: {shown}");
                assert_eq!(shown["charge_retained"], true);
                let leftover = on_disk(&path);
                let paths = leftover["paths"].as_array().unwrap();
                assert!(paths.contains(&"tmp/gomod/m/f".into()), "{leftover}");
                match left {
                    Left::GitFile => assert_eq!(paths[0], ".git", "{case}: {leftover}"),
                    Left::NoGit => assert!(!paths.contains(&".git".into()), "{case}"),
                    Left::ByGit => {}
                }
                assert_eq!(shown["leftover"], leftover, "{case}: {shown}");
                assert!(shown["next_action"]
                    .as_str()
                    .unwrap()
                    .contains("Git stopped half way"));
                assert!(path.join("tmp/gomod/m/f").is_file());
                assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 1);
                let mut confirmed = preview.clone();
                confirmed.push("--confirm-stopped");
                let removed = json(invoke(&f, &confirmed, None));
                assert_eq!(removed["outcome"], "removed", "{case}: {removed}");
                assert_eq!(removed["leftover"], leftover);
                assert_eq!(removed["made_writable"], 1, "{case}: {removed}");
                assert!(!path.exists(), "{case}");
                assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 0);
                assert_eq!(status_of(&f, "inspection")["state"], "retired");
            }
        }
    }
    /// Each folder at the path, its files, the store and its events: what a
    /// refusal leaves as it was.
    fn kept(f: &ManagedFixture) -> (BTreeMap<PathBuf, Vec<u8>>, serde_json::Value) {
        let mut files = tree(&f.root);
        files.extend(tree(&f.repo));
        let status = json(invoke(f, &["status", "--json"], None));
        let events = json(invoke(f, &["events", "--json", "--limit", "1000"], None));
        (
            files,
            serde_json::json!([status["checkouts"], events["last"]]),
        )
    }
    /// Each of `commands` refuses with `not_checkout` for the folder at the
    /// destination of `f`, because of the check `failed`, and `keep` and each
    /// other file stay.
    #[track_caller]
    fn refuses_leftover(
        f: &ManagedFixture,
        commands: &[&[&str]],
        keep: &Path,
        failed: &str,
        case: &str,
    ) {
        let before = kept(f);
        for args in commands {
            let refused = refusal(invoke(f, args, None));
            assert_eq!(
                refused["reason_code"], "not_checkout",
                "{case} {args:?}: {refused}"
            );
            assert!(
                refused["reason"].as_str().unwrap().contains(&format!(
                    "the folder {} is not the checkout of this store ({failed})",
                    f.allocation.destination.display()
                )),
                "{case} {args:?}: {refused}"
            );
        }
        assert!(before == kept(f), "{case}: a file or the store changed");
        assert!(keep.is_file(), "{case}");
    }
    /// A folder where Git stopped half way that is not the folder that the
    /// start made (another inode), or whose `.git` is not the file of the
    /// registration that Git deleted, refuses and stays: a `.git` folder, a
    /// `.git` link to such a file, a `.git` file that names a folder outside
    /// the common Git folder, and one whose registration is there.
    #[test]
    fn a_new_folder_where_git_stopped_half_way_refuses() {
        let cases = [
            (
                "another inode",
                "its device or inode is not that of the folder that the start made",
            ),
            (".git folder", "its .git is not a regular file"),
            (".git link", "its .git is not a regular file"),
            (
                ".git outside",
                "its .git names no folder directly below the worktrees folder of the common Git folder",
            ),
            (
                "registration there",
                "its .git names a Git registration that is still there",
            ),
        ];
        for options in PATHS {
            for (case, failed) in cases {
                let f = fixture();
                json(invoke(&f, &["finish", "inspection"], None));
                stopped_half_way(&f, options, Left::GitFile);
                let path = f.allocation.destination.clone();
                let dot_git = path.join(".git");
                let registration = named_registration(&path);
                match case {
                    "another inode" => {
                        let away = f.temp.path().join("away");
                        std::fs::rename(&path, &away).unwrap();
                        std::fs::create_dir(&path).unwrap();
                        chmod(&away.join("tmp/gomod/m"), 0o755);
                    }
                    ".git folder" => {
                        std::fs::remove_file(&dot_git).unwrap();
                        std::fs::create_dir(&dot_git).unwrap();
                    }
                    ".git link" => {
                        let file = f.temp.path().join("dot-git");
                        std::fs::rename(&dot_git, &file).unwrap();
                        std::os::unix::fs::symlink(&file, &dot_git).unwrap();
                    }
                    ".git outside" => {
                        let outside = f
                            .temp
                            .path()
                            .join("other.git/worktrees")
                            .join(registration.file_name().unwrap());
                        std::fs::write(&dot_git, format!("gitdir: {}\n", outside.display()))
                            .unwrap();
                    }
                    _ => std::fs::create_dir_all(&registration).unwrap(),
                }
                std::fs::write(path.join("notes"), "work\n").unwrap();
                let mut preview = vec!["remove", "inspection"];
                preview.extend(*options);
                let mut confirmed = preview.clone();
                confirmed.push("--confirm-stopped");
                refuses_leftover(
                    &f,
                    &[&preview, &confirmed],
                    &path.join("notes"),
                    failed,
                    &format!("{options:?} {case}"),
                );
                assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 1);
                if case != "another inode" {
                    chmod(&path.join("tmp/gomod/m"), 0o755);
                }
            }
        }
    }
    /// The file system can give a new folder the inode of a folder that Git
    /// deleted: a folder made again where Git removed the checkout, with the
    /// device and inode of the folder that the start made, refuses with
    /// `not_checkout` and stays. The records name the device and inode of the
    /// new folder, so that the reuse is certain on each file system.
    #[test]
    fn a_folder_made_again_with_the_inode_of_the_checkout_refuses() {
        for options in PATHS {
            let case = format!("{options:?}");
            let f = fixture();
            json(invoke(&f, &["finish", "inspection"], None));
            let mut preview = vec!["remove", "inspection"];
            preview.extend(*options);
            let mut confirmed = preview.clone();
            confirmed.push("--confirm-stopped");
            let stopped = invoke(&f, &confirmed, Some("after_native"));
            assert!(!stopped.status.success(), "{case}: {stopped:?}");
            let path = f.allocation.destination.clone();
            assert!(!path.exists(), "{case}");
            std::fs::create_dir(&path).unwrap();
            std::fs::write(path.join("keep"), "new work").unwrap();
            let (device, inode) = dev_ino(&path);
            rewrite_records(
                &f,
                |identity| {
                    identity.directory.device = device;
                    identity.directory.inode = inode;
                },
                |_| {},
            );
            refuses_leftover(
                &f,
                &[&preview, &confirmed],
                &path.join("keep"),
                "it was made after the task was finished, so it is not the folder that the start made",
                &case,
            );
            assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 1);
        }
    }
    /// A removed checkout whose folder is on disk again: the preview lists
    /// the folder in `leftover`, and the confirmed removal deletes it; the
    /// charge, the history and the events do not change.
    #[test]
    fn the_folder_of_a_removed_checkout_on_disk_again_is_deleted() {
        for options in PATHS {
            let f = fixture();
            json(invoke(&f, &["finish", "inspection"], None));
            let mut confirmed = vec!["remove", "inspection", "--confirm-stopped"];
            confirmed.extend(*options);
            assert_eq!(json(invoke(&f, &confirmed, None))["outcome"], "removed");
            let path = f.allocation.destination.clone();
            std::fs::create_dir_all(path.join("tmp")).unwrap();
            std::fs::write(path.join("tmp/x"), "x").unwrap();
            chmod(&path.join("tmp"), 0o555);
            let (_, before) = kept(&f);
            let mut preview = vec!["remove", "inspection"];
            preview.extend(*options);
            let shown = json(invoke(&f, &preview, None));
            assert_eq!(shown["outcome"], "preview", "{options:?}: {shown}");
            assert_eq!(shown["charge_retained"], false);
            let leftover = serde_json::json!({"count": 2, "paths": ["tmp/", "tmp/x"]});
            assert_eq!(shown["leftover"], leftover, "{options:?}: {shown}");
            assert!(path.join("tmp/x").is_file());
            let removed = json(invoke(&f, &confirmed, None));
            assert_eq!(removed["outcome"], "removed", "{options:?}: {removed}");
            assert_eq!(removed["charge_retained"], false);
            assert_eq!(removed["leftover"], leftover);
            assert_eq!(removed["made_writable"], 1, "{options:?}: {removed}");
            assert!(!path.exists(), "{options:?}");
            assert_eq!(kept(&f).1, before, "{options:?}");
            assert_eq!(status_of(&f, "inspection")["state"], "retired");
            assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 0);
        }
    }
    /// Each other folder at the path of a removed checkout refuses with
    /// `not_checkout` and stays: one with a `.git` file, even one that names
    /// a registration that is gone, one whose parent is not the folder of the
    /// record, also when the parent made again has the device and inode of the
    /// record (the record names them here, so that the reuse is certain), and
    /// a link to a folder.
    #[test]
    fn another_folder_at_the_path_of_a_removed_checkout_refuses() {
        for (case, failed) in [
            (".git file", "it has a .git entry"),
            (
                "parent replaced",
                "its parent is not the folder of the removal record",
            ),
            (
                "parent made again with its inode",
                "its parent was made after the removal began, so it is not the folder of the removal record",
            ),
            ("link", "it is not a folder"),
        ] {
            let f = fixture();
            json(invoke(&f, &["finish", "inspection"], None));
            let confirmed: &[&str] = &["remove", "inspection", "--confirm-stopped"];
            assert_eq!(json(invoke(&f, confirmed, None))["outcome"], "removed");
            let path = f.allocation.destination.clone();
            let parent = path.parent().unwrap();
            let keep = match case {
                ".git file" => {
                    std::fs::create_dir(&path).unwrap();
                    let common = &f.allocation.identity.as_ref().unwrap().common_git_dir;
                    let gone = common.join("worktrees/gone");
                    std::fs::write(path.join(".git"), format!("gitdir: {}\n", gone.display()))
                        .unwrap();
                    path.join("notes")
                }
                "parent replaced" => {
                    std::fs::rename(parent, f.temp.path().join("parent")).unwrap();
                    std::fs::create_dir_all(&path).unwrap();
                    path.join("notes")
                }
                "parent made again with its inode" => {
                    std::fs::rename(parent, f.temp.path().join("parent")).unwrap();
                    std::fs::create_dir_all(&path).unwrap();
                    let made = dev_ino(parent);
                    rewrite_records(&f, |_| {}, |record| record.parent = made);
                    path.join("notes")
                }
                _ => {
                    let elsewhere = f.temp.path().join("elsewhere");
                    std::fs::create_dir(&elsewhere).unwrap();
                    std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
                    elsewhere.join("notes")
                }
            };
            std::fs::write(&keep, "work\n").unwrap();
            refuses_leftover(
                &f,
                &[&["remove", "inspection"], confirmed],
                &keep,
                failed,
                case,
            );
        }
    }
    #[test]
    fn sha256_local_history_is_preserved() {
        let f = ManagedFixture::new("sha256", "2");
        f.git(&[
            "commit".as_ref(),
            "--allow-empty".as_ref(),
            "-m".as_ref(),
            "local work".as_ref(),
        ]);
        let output = Command::new("git")
            .current_dir(&f.allocation.destination)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap();
        assert!(output.status.success());
        let root = String::from_utf8(output.stdout).unwrap();
        json(invoke(&f, &["finish", "inspection"], None));
        let removed = json(invoke(
            &f,
            &["remove", "inspection", "--confirm-stopped"],
            None,
        ));
        assert_eq!(removed["outcome"], "removed");
        assert!(removed["preserved_refs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r.as_str().unwrap().ends_with(root.trim())));
        assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 0);
    }
    /// A finished checkout whose removal stopped after Git removed the folder,
    /// before the record of it.
    #[cfg(not(target_os = "macos"))]
    fn stopped_after_native(options: &[&str]) -> ManagedFixture {
        stopped_at("after_native", options)
    }
    /// The same, stopped at `stage`, `after_native` or later.
    #[cfg(not(target_os = "macos"))]
    fn stopped_at(stage: &str, options: &[&str]) -> ManagedFixture {
        let f = ManagedFixture::new("sha1", "2");
        json(invoke(&f, &["finish", "inspection"], None));
        let mut args = vec!["remove", "inspection", "--confirm-stopped"];
        args.extend(options);
        let stopped = invoke(&f, &args, Some(stage));
        assert!(!stopped.status.success(), "{stopped:?}");
        assert!(!f.allocation.destination.exists());
        assert!(!git_lists(&f, &f.allocation.destination));
        f
    }
    /// The preview tells that the removal can be completed and changes
    /// nothing; the confirmed removal records it, ends the charge and keeps
    /// the branch.
    #[test]
    #[cfg(not(target_os = "macos"))]
    fn a_removal_that_git_did_and_work_did_not_record_completes() {
        let f = stopped_after_native(&[]);
        let events = || json(invoke(&f, &["events", "--json", "--limit", "1000"], None));
        let before = events();
        let preview = json(invoke(&f, &["remove", "inspection"], None));
        assert_eq!(preview["outcome"], "preview");
        assert_eq!(preview["charge_retained"], true);
        assert!(
            preview["next_action"]
                .as_str()
                .unwrap()
                .contains("the removal can be completed"),
            "{preview}"
        );
        assert_eq!(events(), before);
        assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 1);
        let confirmed = ["remove", "inspection", "--confirm-stopped"];
        let removed = json(invoke(&f, &confirmed, None));
        assert_eq!(removed["outcome"], "removed");
        assert_eq!(removed["charge_retained"], false);
        assert_eq!(removed["preserved_refs"], preview["preserved_refs"]);
        assert!(removed.get("branch").is_none(), "{removed}");
        assert!(has_branch(&f));
        assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 0);
    }
    #[cfg(not(target_os = "macos"))]
    fn has_branch(f: &ManagedFixture) -> bool {
        let name = f.allocation.request.branch.as_deref().unwrap();
        Command::new("git")
            .current_dir(&f.repo)
            .args(["show-ref", "--verify", "--quiet"])
            .arg(format!("refs/heads/{name}"))
            .status()
            .unwrap()
            .success()
    }
    /// The branch goes when the interrupted removal or this command asked for
    /// it, and stays when another worktree has it checked out.
    #[test]
    #[cfg(not(target_os = "macos"))]
    fn delete_branch_applies_to_a_removal_that_work_did_not_record() {
        let option: &[&str] = &["--delete-branch"];
        for (first, second, elsewhere) in [
            (option, &[][..], false),
            (&[], option, false),
            (&[], option, true),
        ] {
            let case = format!("{first:?} {second:?} {elsewhere}");
            let f = stopped_after_native(first);
            if elsewhere {
                let git = Command::new("git")
                    .current_dir(&f.repo)
                    .args(["worktree", "add"])
                    .arg(f.root.join("other"))
                    .arg(f.allocation.request.branch.as_deref().unwrap())
                    .output()
                    .unwrap();
                assert!(git.status.success(), "{case}: {git:?}");
            }
            let mut args = vec!["remove", "inspection", "--confirm-stopped"];
            args.extend(second);
            let removed = json(invoke(&f, &args, None));
            assert_eq!(removed["outcome"], "removed", "{case}");
            assert_eq!(removed["branch"]["deleted"], !elsewhere, "{case}");
            assert_eq!(has_branch(&f), elsewhere, "{case}");
        }
    }
    /// Each other state of a removal with only its intent stays held, and the
    /// refusal names what is there.
    #[test]
    #[cfg(not(target_os = "macos"))]
    fn an_unrecorded_removal_stays_held_and_names_what_was_found() {
        let confirmed = ["remove", "inspection", "--confirm-stopped"];
        let held = |f: &ManagedFixture, found: &str| {
            for args in [&confirmed[..2], &confirmed[..]] {
                let refused = invoke(f, args, None);
                assert!(!refused.status.success(), "{found}: {refused:?}");
                let stderr = String::from_utf8_lossy(&refused.stderr);
                assert!(stderr.contains("outcome unknown"), "{stderr}");
                assert!(stderr.contains(found), "{found}: {stderr}");
                assert_eq!(json(invoke(f, &["status", "--json"], None))["charged"], 1);
            }
        };
        let f = ManagedFixture::new("sha1", "2");
        json(invoke(&f, &["finish", "inspection"], None));
        assert!(!invoke(&f, &confirmed, Some("after_intent"))
            .status
            .success());
        let path = &f.allocation.destination;
        held(&f, "is there and Git lists it");
        assert!(path.join(".git").is_file());
        std::fs::rename(path, f.temp.path().join("away")).unwrap();
        held(&f, "is gone, but Git still lists it");
        assert!(git_lists(&f, path));

        let f = stopped_after_native(&[]);
        let preserved = f
            .repo
            .join(".git/refs/work-preserved")
            .join(f.allocation.checkout.to_string());
        std::fs::remove_dir_all(preserved).unwrap();
        held(
            &f,
            "the proof of that is incomplete (preservation ref missing",
        );
    }
    #[test]
    fn uncertain_dispatch_never_replays_or_deletes_a_recreated_path() {
        for stage in ["after_intent", "after_native", "after_result"] {
            let f = ManagedFixture::new("sha1", "2");
            json(invoke(&f, &["finish", "inspection"], None));
            let result = invoke(
                &f,
                &["remove", "inspection", "--confirm-stopped"],
                Some(stage),
            );
            assert!(!result.status.success(), "{stage}: {result:?}");
            assert_eq!(f.allocation.destination.exists(), stage == "after_intent");
            std::fs::create_dir_all(&f.allocation.destination).unwrap();
            let sentinel = f.allocation.destination.join("keep");
            std::fs::write(&sentinel, "new work").unwrap();
            let retry = invoke(&f, &["remove", "inspection", "--confirm-stopped"], None);
            assert!(!retry.status.success(), "{stage}: {retry:?}");
            assert_eq!(std::fs::read_to_string(sentinel).unwrap(), "new work");
            assert_eq!(json(invoke(&f, &["status", "--json"], None))["charged"], 1);
        }
    }
}
