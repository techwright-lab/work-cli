//! Bounded inventory only. No allocation, repair, hooks, notifications or network.
use crate::{
    config::{validate_path, Config},
    error::Error,
    store::{self, Charge},
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    path::{Path, PathBuf},
};

const ENTRY_LIMIT: usize = 10_000;
const REGISTRATION_LIMIT: usize = 1024;
const UNSAFE_METADATA: &str = "unsafe Git metadata; registration inventory incomplete";
#[derive(Serialize)]
pub struct Report {
    git: crate::git::GitDiagnostics,
    pub version: u32,
    pub repositories: Vec<PathBuf>,
    pub inventory: Vec<Entry>,
    pub accounting: Accounting,
    /// The sizes of the store files and the limit above which each command
    /// refuses; null when the store is not configured or not readable.
    pub store_size: Option<store::StoreSize>,
    pub managed_filesystem_count: Option<u64>,
    pub headroom: Vec<Headroom>,
    pub uncertainties: Vec<String>,
    pub size_basis: &'static str,
}
#[derive(Serialize)]
pub struct Accounting {
    pub status: &'static str,
    pub charges: Vec<Charge>,
    pub reason: &'static str,
}
#[derive(Serialize)]
pub struct Entry {
    pub path: PathBuf,
    pub registered: bool,
    pub classification: &'static str,
    pub reason: &'static str,
    pub logical_bytes: Option<u64>,
    pub age_seconds: Option<u64>,
    pub age_reason: &'static str,
}
#[derive(Serialize)]
pub struct Headroom {
    pub root: PathBuf,
    pub available_bytes: Option<u64>,
}

fn git(
    invocation: &crate::git::GitInvocation,
    path: &Path,
    args: &[&str],
) -> Result<Vec<u8>, String> {
    let binding = invocation
        .binding()
        .map_err(|_| "selected Git unavailable; registration inventory incomplete")?;
    let command = binding
        .command(std::iter::empty::<&str>(), |command| {
            command
                .arg("--no-optional-locks")
                .arg("-C")
                .arg(path)
                .args(args)
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_TERMINAL_PROMPT", "0");
        })
        .map_err(|_| "selected Git changed; registration inventory incomplete")?;
    let output = command
        .dispatch(|command| {
            crate::bounded_process::output(command, std::time::Duration::from_secs(2), 1024 * 1024)
        })
        .map_err(|_| "selected Git changed; operation may have executed; inventory incomplete")??;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(crate::git::failure_reason(
            "Git command failed; inventory incomplete",
            &output.stderr,
        ))
    }
}
// Reject obvious unsafe metadata before Git opens it. The process deadline is
// still required because these checks cannot eliminate filesystem races.
// Inspect each component before consuming a following `..`: lexical cleanup
// alone could conceal a symlink traversal in Git's relative metadata.
fn metadata_directory(path: &Path) -> Result<PathBuf, &'static str> {
    use std::path::Component;
    if !path.is_absolute() {
        return Err(UNSAFE_METADATA);
    }
    let mut resolved = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                if !resolved.pop() {
                    return Err(UNSAFE_METADATA);
                }
            }
            Component::CurDir => (),
            _ => resolved.push(component.as_os_str()),
        }
        let m = fs::symlink_metadata(&resolved).map_err(|_| UNSAFE_METADATA)?;
        if !m.is_dir() || m.file_type().is_symlink() {
            return Err(UNSAFE_METADATA);
        }
    }
    Ok(resolved)
}
fn precheck_private(path: &Path) -> Result<(), &'static str> {
    validate_path(path, true).map_err(|_| UNSAFE_METADATA)?;
    for name in ["HEAD", "config", "gitdir", "commondir"] {
        let p = path.join(name);
        if fs::symlink_metadata(&p).is_ok() && metadata_text(&p).is_none() {
            return Err(UNSAFE_METADATA);
        }
    }
    Ok(())
}
pub(crate) fn precheck(path: &Path) -> Result<(), &'static str> {
    let marker = path.join(".git");
    let m = fs::symlink_metadata(&marker).map_err(|_| UNSAFE_METADATA)?;
    let common = if m.is_dir() && !m.file_type().is_symlink() {
        marker
    } else {
        let text = metadata_text(&marker).ok_or(UNSAFE_METADATA)?;
        let private = metadata_directory(
            &path.join(
                text.trim_end_matches('\n')
                    .strip_prefix("gitdir: ")
                    .ok_or(UNSAFE_METADATA)?,
            ),
        )?;
        precheck_private(&private)?;
        let relative = metadata_text(&private.join("commondir")).ok_or(UNSAFE_METADATA)?;
        metadata_directory(&private.join(relative.trim_end_matches('\n')))?
    };
    precheck_private(&common)?;
    let worktrees = common.join("worktrees");
    match fs::symlink_metadata(&worktrees) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(UNSAFE_METADATA),
        Ok(_) => {
            validate_path(&worktrees, true).map_err(|_| UNSAFE_METADATA)?;
        }
    }
    for (i, entry) in fs::read_dir(worktrees)
        .map_err(|_| UNSAFE_METADATA)?
        .enumerate()
    {
        if i >= REGISTRATION_LIMIT - 1 {
            return Err("Git registration limit reached; inventory incomplete");
        }
        precheck_private(&entry.map_err(|_| UNSAFE_METADATA)?.path())?;
    }
    Ok(())
}
fn common(invocation: &crate::git::GitInvocation, path: &Path) -> Result<PathBuf, String> {
    precheck(path)?;
    let b = git(
        invocation,
        path,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    )?;
    let p = PathBuf::from(
        std::str::from_utf8(&b)
            .map_err(|_| "non-UTF8 repository identity; inventory incomplete")?
            .trim_end_matches('\n'),
    );
    validate_path(&p, true).map_err(|_| UNSAFE_METADATA.into())
}
fn metadata_text(path: &Path) -> Option<String> {
    let m = fs::symlink_metadata(path).ok()?;
    if !m.is_file() || m.file_type().is_symlink() || m.len() > 8192 {
        return None;
    }
    let mut text = String::new();
    // Nonblocking open also prevents a regular-file-to-FIFO race from hanging.
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::NOFOLLOW).bits() as i32)
        .open(path)
        .ok()?
        .take(8193)
        .read_to_string(&mut text)
        .ok()?;
    (text.len() <= 8192).then_some(text)
}
fn valid_checkout(path: &Path, common_dir: &Path) -> bool {
    if validate_path(path, true).is_err() {
        return false;
    }
    let marker = path.join(".git");
    if marker == common_dir {
        return validate_path(&marker, true).is_ok()
            && metadata_text(&marker.join("HEAD")).is_some();
    }
    let Some(text) = metadata_text(&marker) else {
        return false;
    };
    let Some(private) = text.trim_end_matches('\n').strip_prefix("gitdir: ") else {
        return false;
    };
    let Ok(private) = metadata_directory(&path.join(private)) else {
        return false;
    };
    if private.parent() != Some(common_dir.join("worktrees").as_path()) {
        return false;
    }
    let Some(backlink) = metadata_text(&private.join("gitdir")) else {
        return false;
    };
    let Some(relative) = metadata_text(&private.join("commondir")) else {
        return false;
    };
    let c = metadata_directory(&private.join(relative.trim_end_matches('\n')));
    Path::new(backlink.trim_end_matches('\n')) == marker
        && c.ok().as_deref() == Some(common_dir)
        && metadata_text(&private.join("HEAD")).is_some()
}
/// Apparent regular-file lengths only: no file contents, symlink traversal,
/// cross-device descent or special files. Any incomplete walk is unknown.
fn logical_size(path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    fn walk(path: &Path, dev: u64, budget: &mut usize, depth: usize) -> Option<u64> {
        if *budget == 0 || depth > 32 {
            return None;
        }
        *budget -= 1;
        let m = fs::symlink_metadata(path).ok()?;
        if m.dev() != dev || m.file_type().is_symlink() {
            return None;
        }
        if m.is_file() {
            return Some(m.len());
        }
        if !m.is_dir() {
            return None;
        }
        let mut n = 0u64;
        for e in fs::read_dir(path).ok()? {
            n = n.checked_add(walk(&e.ok()?.path(), dev, budget, depth + 1)?)?;
        }
        Some(n)
    }
    let dev = fs::symlink_metadata(path).ok()?.dev();
    let mut budget = ENTRY_LIMIT;
    walk(path, dev, &mut budget, 0)
}

pub fn report(config: &Config) -> Result<Report, Error> {
    report_with_git(
        config,
        &crate::git::GitInvocation::new(None, config.git_path.clone()),
    )
}
pub(crate) fn report_with_git(
    config: &Config,
    invocation: &crate::git::GitInvocation,
) -> Result<Report, Error> {
    invocation
        .configure(config.git_path.clone())
        .map_err(|_| Error::Config("Git selector changed".into()))?;
    let git_diagnostics = invocation.diagnostics();
    let mut roots = config
        .roots
        .iter()
        .map(|p| validate_path(p, true))
        .collect::<Result<Vec<_>, _>>()?;
    roots.sort();
    for (i, root) in roots.iter().enumerate() {
        if root.parent().is_none() || roots[i + 1..].iter().any(|p| p.starts_with(root)) {
            return Err(Error::Config("ambiguous managed roots".into()));
        }
    }
    let mut uncertainties = Vec::new();
    let mut repository_failures = Vec::new();
    if config.roots.is_empty() || config.repositories.is_empty() {
        uncertainties.push("repository inventory not configured; inventory unknown");
    }
    if invocation.binding().is_err() {
        uncertainties.push("selected Git unavailable; registration inventory incomplete");
    }
    let mut repos = BTreeMap::new();
    for repo in &config.repositories {
        validate_path(repo, true)?;
        match common(invocation, repo) {
            Ok(c) => {
                repos.entry(c).or_insert(repo);
            }
            Err(reason) => repository_failures.push(reason),
        }
    }
    let mut entries = BTreeMap::new();
    for (c, repo) in &repos {
        let list = match precheck(repo)
            .map_err(String::from)
            .and_then(|()| git(invocation, repo, &["worktree", "list", "--porcelain", "-z"]))
        {
            Ok(list) => list,
            Err(reason) => {
                repository_failures.push(reason);
                continue;
            }
        };
        let Ok(list) = std::str::from_utf8(&list) else {
            uncertainties.push("non-UTF8 registration unsupported");
            continue;
        };
        for (count, p) in list
            .split('\0')
            .filter_map(|f| f.strip_prefix("worktree "))
            .enumerate()
        {
            if count >= REGISTRATION_LIMIT || entries.len() >= REGISTRATION_LIMIT {
                uncertainties.push("Git registration limit reached; inventory incomplete");
                break;
            }
            {
                let path = PathBuf::from(p);
                if !path.is_absolute() {
                    uncertainties.push("invalid registration path");
                    continue;
                }
                let valid = valid_checkout(&path, c);
                entries.insert(path.clone(), Entry { age_seconds: None, age_reason: "lifecycle timestamps unavailable; age unknown", logical_bytes: logical_size(&path), path, registered: true,
                    classification: if valid { "legacy" } else { "unknown" },
                    reason: if valid { "registered Git checkout; legacy/unmanaged candidate, managed identity not certified" }
                    else { "partial, missing or recreated checkout/private Git metadata; reconciliation required" } });
            }
        }
    }
    let registered: BTreeSet<_> = entries.keys().cloned().collect();
    let mut headroom = Vec::new();
    for root in &roots {
        let available_bytes = rustix::fs::statvfs(root)
            .ok()
            .and_then(|s| s.f_bavail.checked_mul(s.f_frsize));
        headroom.push(Headroom {
            root: root.clone(),
            available_bytes,
        });
        let Ok(children) = fs::read_dir(root) else {
            uncertainties.push("managed root unreadable");
            continue;
        };
        for (i, child) in children.enumerate() {
            if i >= 1000 {
                uncertainties.push("managed root child limit reached; inventory incomplete");
                break;
            }
            let Ok(child) = child else {
                uncertainties.push("managed root entry unreadable");
                continue;
            };
            let path = child.path();
            if path.to_str().is_none() {
                uncertainties.push("non-UTF8 child path omitted; inventory incomplete");
                continue;
            }
            if registered.contains(&path) {
                continue;
            }
            let has_git_marker = fs::symlink_metadata(path.join(".git")).is_ok();
            let unsafe_path = validate_path(&path, true).is_err()
                || (has_git_marker && !repos.keys().any(|c| valid_checkout(&path, c)));
            entries.entry(path.clone()).or_insert_with(|| Entry { age_seconds: None, age_reason: "lifecycle timestamps unavailable; age unknown", logical_bytes: logical_size(&path), path, registered: false,
                classification: if unsafe_path { "unknown" } else { "unmanaged" },
                reason: if unsafe_path { "unregistered partial/recreated path or malformed/missing Git metadata; reconciliation required" }
                    else { "unregistered immediate child; subtree not searched for nested checkouts" } });
        }
    }
    let mut too_large = None;
    let charges = config
        .trusted_registry
        .as_ref()
        .zip(config.store_dir.as_ref())
        .and_then(
            |(registry, store)| match store::report_existing(registry, store, &roots) {
                Ok(charges) => Some(charges),
                Err(error) => {
                    if matches!(error, store::StoreError::TooLarge(_)) {
                        too_large = Some(error.to_string());
                    }
                    None
                }
            },
        );
    // After the accounting, which on macOS moves a log that is above the limit.
    let store_size = config
        .store_dir
        .as_ref()
        .and_then(|dir| store::StoreSize::measure(dir, "store.sqlite").ok());
    let status = if charges.is_some() {
        "available"
    } else {
        "unknown"
    };
    let mut uncertainties: Vec<String> = uncertainties.into_iter().map(str::to_owned).collect();
    uncertainties.extend(repository_failures);
    uncertainties.extend(too_large);
    if let Ok(binding) = invocation.binding() {
        let (found, oldest) = (binding.version(), crate::git::OLDEST_RUN_GIT_VERSION);
        if found < oldest {
            uncertainties.push(format!(
                "Git {found} is older than the oldest version Work was run with ({oldest})"
            ));
        }
    }
    uncertainties.sort();
    uncertainties.dedup();
    Ok(Report { git: git_diagnostics, version: 1, repositories: repos.into_keys().collect(), inventory: entries.into_values().collect(),
        accounting: Accounting { status, charges: charges.unwrap_or_default(), reason: "accounting records lack checkout filesystem paths; cannot certify managed filesystem identity yet. Unknown means missing, partial, unsafe, unreadable or over-budget authority/store evidence; no initialization or repair attempted" },
        store_size,
        managed_filesystem_count: None, headroom, uncertainties,
        size_basis: "bounded logical regular-file lengths, not allocated or reclaimed disk bytes; null means incomplete/unsafe. Immediate root children only; nested checkouts are not exhaustively discovered. SQLite read-only WAL locks may update existing SHM bookkeeping; not byte immutability" })
}

#[cfg(test)]
mod git_diagnostic_tests {
    #[test]
    fn prerequisite_diagnostics_need_no_configured_repository_or_authority() {
        assert!(super::report(&crate::config::Config::default()).is_ok());
    }
}
