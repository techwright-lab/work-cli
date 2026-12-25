//! Read/verify checkout identity and qualify Git's supported move operation.
//! This is not retirement authority: callers must establish quiescence and persist
//! intent first. Rename does not revoke cwd/open FDs. No removal or rename fallback.
use std::{
    fs, io,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DirectoryIdentity {
    pub device: u64,
    pub inode: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CheckoutIdentity {
    pub path: PathBuf,
    pub private_git_dir: PathBuf,
    pub common_git_dir: PathBuf,
    pub directory: DirectoryIdentity,
    pub head: String,
    pub boot_id: String,
}
fn hold(reason: &str) -> io::Error {
    io::Error::other(reason)
}
// An identity check reads metadata, so its time does not grow with the tree.
const QUERY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
// A write of a whole tree takes time in proportion to the tree and to the load
// of the host. A write killed part way leaves a partial checkout and a held
// allocation, so allow a large tree, as removal does.
const TREE_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);
fn git(
    invocation: &crate::git::GitInvocation,
    path: &Path,
    args: &[&std::ffi::OsStr],
) -> io::Result<String> {
    git_within(invocation, path, args, QUERY_TIMEOUT, None)
}
/// One Git call in `path`. With `ceiling`, Git looks for no repository in
/// `ceiling` or above it (`GIT_CEILING_DIRECTORIES`).
fn git_within(
    invocation: &crate::git::GitInvocation,
    path: &Path,
    args: &[&std::ffi::OsStr],
    timeout: std::time::Duration,
    ceiling: Option<&Path>,
) -> io::Result<String> {
    let binding = invocation.require()?;
    let command = binding
        .command(std::iter::empty::<&str>(), |command| {
            command
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("LC_ALL", "C")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_TERMINAL_PROMPT", "0")
                // Identity is the stored object graph, never user-supplied parents.
                // Override legacy grafts as well as modern replacement objects.
                .env("GIT_GRAFT_FILE", "/dev/null")
                // Partial clones must not fetch missing objects during authority
                // proof. The variable, unlike --no-lazy-fetch, does not make a Git
                // older than 2.44 refuse; such a Git has no lazy-fetch switch at all.
                .env("GIT_NO_LAZY_FETCH", "1")
                .args(["--no-replace-objects"])
                .args([
                    "-c",
                    "core.hooksPath=/dev/null",
                    "-c",
                    "core.fsmonitor=false",
                    "-c",
                    "credential.helper=",
                ])
                .args(args)
                .current_dir(path);
            if let Some(ceiling) = ceiling {
                command.env("GIT_CEILING_DIRECTORIES", ceiling);
            }
        })
        .map_err(|_| hold("Git binding changed before identity dispatch"))?;
    let output = command
        .dispatch(|command| crate::bounded_process::output(command, timeout, 1024 * 1024))
        .map_err(std::io::Error::other)?
        .map_err(hold)?;
    if !output.status.success() {
        return Err(hold(&crate::git::failure_reason(
            "Git operation failed; hold for reconciliation (no fallback)",
            &output.stderr,
        )));
    }
    String::from_utf8(output.stdout)
        .map(|s| s.trim_end_matches('\n').to_owned())
        .map_err(|_| hold("non-UTF8 Git identity unsupported"))
}
#[cfg(not(target_os = "macos"))]
fn boot_identity() -> io::Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned())
}
/// Two equal observations of the kernel boot session, or a hold. There is no
/// substitute identity when the observation is missing, malformed or nil.
#[cfg(target_os = "macos")]
fn boot_identity() -> io::Result<String> {
    let observe =
        || work_darwin::boot_session_uuid().map_err(|_| hold("boot session identity unavailable"));
    let first = observe()?;
    if observe()? != first {
        return Err(hold("boot session identity changed during observation"));
    }
    Ok(darwin_boot_id(&first))
}
#[cfg(target_os = "macos")]
const DARWIN_BOOT_PROVIDER: &str = "darwin-bootsession-v1:";
// The Darwin provider and version travel as a prefix inside the existing boot_id
// string. The tag also fixes the meaning of the recorded device and inode; a change
// of meaning needs a new tag version. This is the only place that encodes it.
#[cfg(target_os = "macos")]
fn darwin_boot_id(session: &work_darwin::BootSessionUuid) -> String {
    let uuid = session.as_bytes().iter().copied().map(char::from);
    DARWIN_BOOT_PROVIDER.chars().chain(uuid).collect()
}
/// Whether a recorded boot identity came from this platform's provider. One
/// from another provider is incomparable: neither this boot nor an earlier one.
#[cfg(target_os = "macos")]
fn recorded_by_native_boot_provider(recorded: &str) -> bool {
    recorded
        .strip_prefix(DARWIN_BOOT_PROVIDER)
        .is_some_and(|uuid| {
            let frame = [uuid.as_bytes(), &[0]].concat();
            work_darwin::parse_boot_session_uuid(&frame)
                .is_ok_and(|session| session.as_bytes() == uuid.as_bytes())
        })
}
/// Whether the recorded device number still fits this checkout. A device
/// number may change only across a reboot, and only a boot identity from this
/// platform's provider can show one: a foreign record never reads as a reboot.
pub(crate) fn device_fits_record(current: &CheckoutIdentity, prior: &CheckoutIdentity) -> bool {
    device_fits(
        prior,
        prior.directory.device,
        &current.boot_id,
        current.directory.device,
    )
}
/// Whether `device`, observed in the boot `boot_id`, fits the device `recorded`
/// in the boot of `prior`: the same device in the same boot, any device after a
/// reboot.
pub(crate) fn device_fits(
    prior: &CheckoutIdentity,
    recorded: u64,
    boot_id: &str,
    device: u64,
) -> bool {
    #[cfg(target_os = "macos")]
    if !recorded_by_native_boot_provider(&prior.boot_id) {
        return false;
    }
    // Linux records a bare kernel UUID, so any provider-tagged value is foreign.
    #[cfg(target_os = "linux")]
    if prior.boot_id.contains(':') {
        return false;
    }
    boot_id != prior.boot_id || device == recorded
}
/// Whether a folder whose device and inode are `current` now is the folder
/// `recorded` in the boot of `prior`: the same inode, and a device that fits
/// (see `device_fits`).
pub(crate) fn same_folder(
    prior: &CheckoutIdentity,
    recorded: (u64, u64),
    current: (u64, u64),
) -> io::Result<bool> {
    Ok(current == recorded
        || (current.1 == recorded.1
            && device_fits(prior, recorded.0, &boot_identity()?, current.0)))
}
/// Open first, then validate the descriptor: no symlink/FIFO/device or unbounded reads.
pub(crate) fn read_metadata(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(hold("non-regular Git metadata"));
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(hold("Git metadata exceeds byte limit"));
    }
    Ok(bytes)
}

/// Controlled creation: executable checkout filters (including LFS) are unsupported.
/// Inspect every effective value, including includes and worktree-local configuration.
pub(crate) fn preflight_creation_with_git(
    invocation: &crate::git::GitInvocation,
    path: &Path,
) -> io::Result<()> {
    // --list succeeds for an empty filter set, unlike --get-regexp's ambiguous exit 1.
    let config = query_with_git(invocation, path, &["config", "--null", "--list"])?;
    for entry in config.split('\0') {
        if let Some((key, value)) = entry.split_once('\n') {
            let key = key.to_ascii_lowercase();
            // A new private gitdir/branch can activate previously inactive config.
            // Until target-context includes are qualified, fail closed, not override.
            if key.starts_with("includeif.") {
                return Err(hold(
                    "conditional Git configuration unsupported for controlled creation",
                ));
            }
            if key.starts_with("filter.")
                && (key.ends_with(".smudge") || key.ends_with(".process"))
                && !value.is_empty()
            {
                return Err(hold(
                    "executable checkout filters unsupported; no filter override is available",
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn query(path: &Path, args: &[&str]) -> io::Result<String> {
    query_with_git(&crate::git::GitInvocation::new(None, None), path, args)
}
pub(crate) fn query_with_git(
    invocation: &crate::git::GitInvocation,
    path: &Path,
    args: &[&str],
) -> io::Result<String> {
    query_bounded(invocation, path, args, None)
}
fn query_bounded(
    invocation: &crate::git::GitInvocation,
    path: &Path,
    args: &[&str],
    ceiling: Option<&Path>,
) -> io::Result<String> {
    git_within(
        invocation,
        path,
        &args.iter().map(std::ffi::OsStr::new).collect::<Vec<_>>(),
        QUERY_TIMEOUT,
        ceiling,
    )
}
/// The same controlled Git call as `query_with_git`, for a call that writes a
/// whole tree (`git worktree add`): only its time limit differs.
pub(crate) fn write_tree_with_git(
    invocation: &crate::git::GitInvocation,
    path: &Path,
    args: &[&str],
) -> io::Result<String> {
    git_within(
        invocation,
        path,
        &args.iter().map(std::ffi::OsStr::new).collect::<Vec<_>>(),
        TREE_WRITE_TIMEOUT,
        None,
    )
}
impl CheckoutIdentity {
    pub fn inspect(path: &Path) -> io::Result<Self> {
        Self::inspect_with_git(&crate::git::GitInvocation::new(None, None), path)
    }
    pub(crate) fn inspect_with_git(
        invocation: &crate::git::GitInvocation,
        path: &Path,
    ) -> io::Result<Self> {
        Self::inspect_in(invocation, path, false)
    }
    /// The same inspection, with Git stopped at the folder: each of its Git
    /// calls gets the parent of `path` in `GIT_CEILING_DIRECTORIES`, so a folder
    /// with no `.git` of its own fails, and no repository above it answers.
    /// Removal inspects its destination this way.
    pub(crate) fn inspect_folder_with_git(
        invocation: &crate::git::GitInvocation,
        path: &Path,
    ) -> io::Result<Self> {
        Self::inspect_in(invocation, path, true)
    }
    fn inspect_in(
        invocation: &crate::git::GitInvocation,
        path: &Path,
        bounded: bool,
    ) -> io::Result<Self> {
        if fs::symlink_metadata(path)?.file_type().is_symlink() {
            return Err(hold("symlink checkout unsupported"));
        }
        let path = path.canonicalize()?;
        let meta = fs::metadata(&path)?;
        let ceiling = if bounded {
            Some(
                path.parent()
                    .ok_or_else(|| hold("checkout has no parent folder"))?,
            )
        } else {
            None
        };
        let query = |args: &[&str]| query_bounded(invocation, &path, args, ceiling);
        let top = PathBuf::from(query(&["rev-parse", "--show-toplevel"])?).canonicalize()?;
        if top != path {
            return Err(hold("not a worktree root"));
        }
        let private_git_dir = PathBuf::from(query(&[
            "rev-parse",
            "--path-format=absolute",
            "--git-dir",
        ])?)
        .canonicalize()?;
        let common_git_dir = PathBuf::from(query(&[
            "rev-parse",
            "--path-format=absolute",
            "--git-common-dir",
        ])?)
        .canonicalize()?;
        if private_git_dir != common_git_dir {
            let backlink =
                String::from_utf8(read_metadata(&private_git_dir.join("gitdir"), 16384)?)
                    .map_err(|_| hold("non-UTF8 backlink"))?;
            if Path::new(backlink.trim_end_matches('\n')) != path.join(".git") {
                return Err(hold("Git backlink mismatch"));
            }
            let registration = query(&["worktree", "list", "--porcelain", "-z"])?;
            let expected = format!(
                "worktree {}",
                path.to_str()
                    .ok_or_else(|| hold("non-UTF8 path unsupported"))?
            );
            if !registration.split('\0').any(|field| field == expected) {
                return Err(hold("worktree registration mismatch"));
            }
        }
        Ok(Self {
            head: query(&["rev-parse", "HEAD"])?,
            boot_id: boot_identity()?,
            path,
            private_git_dir,
            common_git_dir,
            directory: DirectoryIdentity {
                device: meta.dev(),
                inode: meta.ino(),
            },
        })
    }
}
/// Same-filesystem Git move only. Error after Git success means the destination
/// may exist: retain accounting and reconcile, never retry by deleting either name.
/// Cooperative guard, NOT race-free exclusion against same-UID concurrent mutation.
pub fn move_worktree(
    expected: &CheckoutIdentity,
    destination: &Path,
) -> io::Result<CheckoutIdentity> {
    move_worktree_with_git(
        &crate::git::GitInvocation::new(None, None),
        expected,
        destination,
    )
}
pub(crate) fn move_worktree_with_git(
    invocation: &crate::git::GitInvocation,
    expected: &CheckoutIdentity,
    destination: &Path,
) -> io::Result<CheckoutIdentity> {
    let current = CheckoutIdentity::inspect_with_git(invocation, &expected.path)?;
    if &current != expected {
        return Err(hold("identity changed; reconcile"));
    }
    if current.private_git_dir == current.common_git_dir
        || current.path.join(".gitmodules").exists()
        || current.private_git_dir.join("modules").exists()
    {
        return Err(hold("main/submodule layout unsupported"));
    }
    if fs::symlink_metadata(destination).is_ok() {
        return Err(hold("destination exists"));
    }
    let parent = destination
        .parent()
        .ok_or_else(|| hold("destination parent missing"))?
        .canonicalize()?;
    if fs::metadata(&parent)?.dev() != current.directory.device {
        return Err(hold("cross-filesystem move unsupported"));
    }
    let name = destination
        .file_name()
        .ok_or_else(|| hold("invalid destination"))?;
    let destination = parent.join(name);
    // Revalidate immediately before the only mutation. No force, no blind rename.
    if CheckoutIdentity::inspect_with_git(invocation, &expected.path)? != current {
        return Err(hold("identity changed before move"));
    }
    git(
        invocation,
        &current.path,
        &[
            "worktree".as_ref(),
            "move".as_ref(),
            "--".as_ref(),
            current.path.as_os_str(),
            destination.as_os_str(),
        ],
    )?;
    let moved = CheckoutIdentity::inspect_with_git(invocation, &destination)?;
    if moved.directory != current.directory
        || moved.private_git_dir != current.private_git_dir
        || moved.common_git_dir != current.common_git_dir
        || moved.head != current.head
        || moved.boot_id != current.boot_id
    {
        return Err(hold("post-move identity mismatch; reconcile both paths"));
    }
    Ok(moved)
}

#[cfg(all(test, target_os = "macos"))]
mod darwin_boot_tests {
    use super::*;

    #[test]
    fn boot_identity_is_stable_and_names_its_provider() {
        let boot = boot_identity().unwrap();
        assert_eq!(boot_identity().unwrap(), boot);
        let uuid = boot.strip_prefix("darwin-bootsession-v1:").unwrap();
        assert_eq!(uuid.len(), 36);
        assert!(uuid
            .bytes()
            .all(|b| b == b'-' || b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert_ne!(uuid, "00000000-0000-0000-0000-000000000000");
        assert!(recorded_by_native_boot_provider(&boot));
    }

    #[test]
    fn records_from_another_provider_or_malformed_records_never_match() {
        let linux = "5f0c3b1e-8d2a-4c6f-9b1a-2e7d4f6a8c01";
        let tagged = format!("darwin-bootsession-v1:{linux}");
        assert!(recorded_by_native_boot_provider(&tagged));
        for recorded in [
            linux.to_owned(),
            String::new(),
            "darwin-bootsession-v1:".to_owned(),
            format!("darwin-bootsession-v2:{linux}"),
            tagged.to_uppercase(),
            format!("darwin-bootsession-v1:{}", linux.to_uppercase()),
            "darwin-bootsession-v1:00000000-0000-0000-0000-000000000000".to_owned(),
            format!("{tagged}\n"),
        ] {
            assert!(!recorded_by_native_boot_provider(&recorded), "{recorded}");
        }
    }

    fn checkout(boot_id: &str, device: u64) -> CheckoutIdentity {
        CheckoutIdentity {
            path: "/checkout".into(),
            private_git_dir: "/checkout/.git".into(),
            common_git_dir: "/checkout/.git".into(),
            directory: DirectoryIdentity { device, inode: 7 },
            head: "0".repeat(40),
            boot_id: boot_id.to_owned(),
        }
    }

    #[test]
    fn device_change_is_a_reboot_only_between_native_boot_identities() {
        let this_boot = "darwin-bootsession-v1:5f0c3b1e-8d2a-4c6f-9b1a-2e7d4f6a8c01";
        let earlier_boot = "darwin-bootsession-v1:0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";
        let linux_boot = "5f0c3b1e-8d2a-4c6f-9b1a-2e7d4f6a8c01";
        let current = checkout(this_boot, 2);

        assert!(device_fits_record(&current, &checkout(this_boot, 2)));
        assert!(device_fits_record(&current, &checkout(earlier_boot, 1)));
        assert!(!device_fits_record(&current, &checkout(this_boot, 1)));
        assert!(!device_fits_record(&current, &checkout(linux_boot, 1)));
        assert!(!device_fits_record(&current, &checkout(linux_boot, 2)));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_boot_tests {
    use super::*;

    fn checkout(boot_id: &str, device: u64) -> CheckoutIdentity {
        CheckoutIdentity {
            path: "/checkout".into(),
            private_git_dir: "/checkout/.git".into(),
            common_git_dir: "/checkout/.git".into(),
            directory: DirectoryIdentity { device, inode: 7 },
            head: "0".repeat(40),
            boot_id: boot_id.to_owned(),
        }
    }

    #[test]
    fn provider_tagged_records_never_read_as_a_reboot() {
        let this_boot = "5f0c3b1e-8d2a-4c6f-9b1a-2e7d4f6a8c01";
        let earlier_boot = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";
        let darwin_boot = format!("darwin-bootsession-v1:{earlier_boot}");
        let current = checkout(this_boot, 2);

        assert!(device_fits_record(&current, &checkout(this_boot, 2)));
        assert!(device_fits_record(&current, &checkout(earlier_boot, 1)));
        assert!(!device_fits_record(&current, &checkout(this_boot, 1)));
        assert!(device_fits_record(&current, &checkout("not-a-uuid", 1)));
        assert!(!device_fits_record(&current, &checkout(&darwin_boot, 1)));
        assert!(!device_fits_record(&current, &checkout(&darwin_boot, 2)));
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn git_child_environment_is_minimal() {
        if std::env::var_os("WORK_ENV_PROBE").is_some() {
            let temp = tempfile::tempdir().unwrap();
            let env = super::query(temp.path(), &["-c", "alias.probe=!env", "probe"]).unwrap();
            assert!(
                !env.contains("must-not-reach-git"),
                "credential leaked: {env}"
            );
            assert!(!env.contains("WORK_ENV_PROBE="));
            return;
        }
        assert!(std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "identity::tests::git_child_environment_is_minimal"
            ])
            .env("WORK_ENV_PROBE", "1")
            .env("AWS_SECRET_ACCESS_KEY", "must-not-reach-git")
            .env("GITHUB_TOKEN", "must-not-reach-git")
            .status()
            .unwrap()
            .success());
    }

    // A Git call of three seconds: past the limit of an identity check, well
    // within the limit of a tree write.
    #[test]
    fn a_tree_write_outlasts_the_limit_of_an_identity_check() {
        let temp = tempfile::tempdir().unwrap();
        let slow = ["-c", "alias.slow=!sleep 3", "slow"];
        let git = crate::git::GitInvocation::new(None, None);
        let started = std::time::Instant::now();
        let error = super::query_with_git(&git, temp.path(), &slow).unwrap_err();
        assert!(
            error.to_string().starts_with("Git runtime limit reached"),
            "{error}"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(3));
        let started = std::time::Instant::now();
        super::write_tree_with_git(&git, temp.path(), &slow).unwrap();
        assert!(started.elapsed() >= std::time::Duration::from_secs(3));
    }
}
