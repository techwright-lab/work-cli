//! The folder on disk again: a folder at the destination of a checkout whose
//! removal Git stopped half way, or whose removal is recorded. It is no Git
//! checkout any more, so work runs no Git command in it.
//!
//! - **Half way.** The record has the intent, Git does not list the folder,
//!   and the folder is there: `git worktree remove` deleted the registration
//!   and stopped. When the device and inode of the folder are those of the
//!   record's checkout identity (after a reboot the device can be another),
//!   and the folder was made before the task was finished, it is the folder
//!   that the start made and Git began to delete.
//!   Git deletes the entries in the order of the file system, so its `.git`
//!   file can stay: a regular file of one line `gitdir: PATH` whose PATH is
//!   directly below the folder `worktrees` of the common Git folder and is
//!   gone is part of the leftover; each other `.git` refuses.
//! - **A retired checkout.** A writer made the folder again after the removal.
//!   When its parent is the folder of the removal record (device and inode, see
//!   `same_folder`, made before the removal began), it is a folder on the
//!   device of that parent and no mount point, has no `.git` entry, and Git
//!   does not list it, it is that folder and nothing else.
//!
//! A file system can give the inode of a deleted folder to a new folder at
//! the same path, so a device and an inode alone do not name a folder. Its
//! birth time does: the file system sets it when it makes the folder, and no
//! call changes it on Linux; on macOS it can move back, but APFS gives no
//! inode number twice. The folder of the checkout was made before the finish,
//! and the parent of the record before the removal began: the time of each is
//! in its operation, a UUIDv7 that work made then (see `made_before`).
//!
//! The preview lists what the folder holds in `leftover`; with
//! `--confirm-stopped` work deletes it: it walks the folder from the open
//! folder that it checked, gives each folder the write bit of the owner as
//! `writable` does, deletes each entry, follows no link and enters no folder on
//! another device. Each other folder refuses with `not_checkout` and stays.
use super::*;
use crate::{allocate::Allocation, git::GitInvocation as Invocation};
use rustix::fs::{self as rfs, AtFlags, FileType, Mode};
use std::{
    ffi::{CStr, CString},
    os::fd::OwnedFd,
    time::{Duration, SystemTime},
};

const SHOWN_PATHS: usize = 10;

/// What a folder on disk again holds: each entry below it (a folder ends in
/// `/`), counted, and the first ten in the order of the walk.
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub(crate) struct Leftover {
    pub count: u64,
    pub paths: Vec<String>,
}

/// Which folder the destination must be, for the removal of the history.
#[derive(Clone, Copy)]
pub(super) enum Case<'a> {
    /// The removal that Git stopped half way: the folder of the checkout
    /// identity of the record, made before the task was finished, with the
    /// `.git` file that Git left or none.
    HalfWay(&'a journal::History),
    /// A retired checkout: a new folder whose parent is that of the removal
    /// record, made before the removal began.
    Retired(&'a journal::History),
}

/// The folder at the destination after its check: open, with its open parent.
pub(super) struct Found {
    parent: OwnedFd,
    folder: OwnedFd,
    name: CString,
    path: PathBuf,
    device: u64,
    /// The charge of the checkout stays until the removal is recorded.
    held: bool,
    pub leftover: Leftover,
}

/// The device and inode of an open file.
fn dev_ino(fd: &OwnedFd) -> std::io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::File::from(fd.try_clone()?).metadata()?;
    Ok((metadata.dev(), metadata.ino()))
}

/// Whether the open folder `fd` is the root of a mount. A bind mount of the
/// same file system has the device of its parent; only the mount tells it.
#[cfg(target_os = "linux")]
fn mount_root(fd: &OwnedFd) -> rustix::io::Result<bool> {
    use rfs::{StatxAttributes, StatxFlags};
    let stat = rfs::statx(fd, c"", AtFlags::EMPTY_PATH, StatxFlags::BASIC_STATS)?;
    Ok(stat
        .stx_attributes_mask
        .contains(StatxAttributes::MOUNT_ROOT)
        && stat.stx_attributes.contains(StatxAttributes::MOUNT_ROOT))
}
/// On macOS each mount has a device of its own.
#[cfg(not(target_os = "linux"))]
fn mount_root(_fd: &OwnedFd) -> rustix::io::Result<bool> {
    Ok(false)
}

/// The time of the UUIDv7 `operation`: when work made it.
fn time_of(operation: Uuid) -> Result<SystemTime> {
    let (seconds, nanos) = operation
        .get_timestamp()
        .ok_or("the operation of the record is not a UUIDv7")?
        .to_unix();
    Ok(SystemTime::UNIX_EPOCH + Duration::new(seconds, nanos))
}

/// Whether the open folder `fd` was made before `time`: `None` when its birth
/// time is before `time`. Else the check that it fails: `after` when it was
/// made at `time` or later, `unknown` when its file system gives no birth
/// time (then work cannot tell it from a new folder).
fn made_before(
    fd: &OwnedFd,
    time: SystemTime,
    after: &'static str,
    unknown: &'static str,
) -> std::io::Result<Option<&'static str>> {
    match std::fs::File::from(fd.try_clone()?).metadata()?.created() {
        Ok(born) if born < time => Ok(None),
        Ok(_) => Ok(Some(after)),
        Err(e) if e.kind() == std::io::ErrorKind::Unsupported => Ok(Some(unknown)),
        Err(e) => Err(e),
    }
}

fn suffix(held: bool) -> &'static str {
    if held {
        "; capacity held"
    } else {
        ""
    }
}

/// The refusal for the folder `path` that fails a check.
fn refused(path: &Path, held: bool, failed: &str) -> String {
    format!(
        "the folder {} is not the checkout of this store ({failed}); work deletes nothing in it{}",
        path.display(),
        suffix(held)
    )
}

fn cannot(path: &Path, what: &str, e: impl std::fmt::Display, held: bool) -> String {
    format!(
        "work cannot {what} {} ({e}); fix the cause, then run the same command again{}",
        path.display(),
        suffix(held)
    )
}

/// Whether the `.git` entry of the open `folder`, whose `stat` is given, is
/// the file that Git leaves when it stops half way: Git deletes the entries of
/// the folder in the order of the file system, stops at the first that it
/// cannot delete, and then deletes the registration, so `.git` can stay. It is
/// that file when it is a regular file of one line `gitdir: PATH`, read with no
/// link followed, and PATH is directly below the folder `worktrees` of `common`
/// and is gone. `None` when it is, else the check that it fails.
fn left_by_git(
    folder: &OwnedFd,
    stat: &rfs::Stat,
    common: &Path,
) -> std::io::Result<Option<&'static str>> {
    use std::io::Read;
    const NOT_A_FILE: Option<&str> = Some("its .git is not a regular file");
    const NOT_ONE_LINE: Option<&str> = Some("its .git is not one line gitdir: PATH");
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Ok(NOT_A_FILE);
    }
    let flags =
        rfs::OFlags::RDONLY | rfs::OFlags::NOFOLLOW | rfs::OFlags::NONBLOCK | rfs::OFlags::CLOEXEC;
    let file = match rfs::openat(folder, c".git", flags, Mode::empty()) {
        Ok(file) => file,
        Err(rustix::io::Errno::LOOP) => return Ok(NOT_A_FILE),
        Err(e) => return Err(e.into()),
    };
    // rustix's Stat on both sides: its fields have the types of the system.
    let opened = rfs::fstat(&file)?;
    if FileType::from_raw_mode(opened.st_mode) != FileType::RegularFile
        || (opened.st_dev, opened.st_ino) != (stat.st_dev, stat.st_ino)
    {
        return Ok(NOT_A_FILE);
    }
    let file = std::fs::File::from(file);
    // One line of a path, as `retirement` reads the `.git` of a checkout.
    let longest = crate::quarantine_journal::MAX_PATH_BYTES + b"gitdir: \n".len();
    let mut bytes = Vec::new();
    file.take(longest as u64 + 1).read_to_end(&mut bytes)?;
    let line = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    let named = match line.strip_prefix(b"gitdir: ") {
        Some(named) if bytes.len() <= longest && !named.is_empty() && !named.contains(&b'\n') => {
            Path::new(std::ffi::OsStr::from_bytes(named))
        }
        _ => return Ok(NOT_ONE_LINE),
    };
    if named.file_name().is_none() || named.parent() != Some(&common.join("worktrees")) {
        return Ok(Some(
            "its .git names no folder directly below the worktrees folder of the common Git folder",
        ));
    }
    match std::fs::symlink_metadata(named) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Ok(_) => Ok(Some(
            "its .git names a Git registration that is still there",
        )),
        Err(e) => Err(e),
    }
}

/// Opens and checks the folder at the destination of `a` for `case`.
pub(super) fn find(invocation: &Invocation, a: &Allocation, case: Case<'_>) -> Result<Found> {
    let held = matches!(case, Case::HalfWay(_));
    let refuse = |failed: &str| refused(&a.destination, held, failed);
    let path = a.destination.clone();
    let parent_path = path.parent().ok_or("missing parent")?;
    let name = CString::new(
        path.file_name()
            .ok_or("missing basename")?
            .as_encoded_bytes(),
    )
    .map_err(|_| "unsupported checkout path")?;
    let parent =
        rfs::openat(rfs::CWD, parent_path, writable::FOLDER, Mode::empty()).map_err(|e| {
            cannot(
                parent_path,
                "open the folder",
                std::io::Error::from(e),
                held,
            )
        })?;
    let parent_id = dev_ino(&parent).map_err(|e| cannot(parent_path, "read", e, held))?;
    if let Case::Retired(h) = case {
        if !same_folder(a, &h.record, h.record.parent, parent_id)? {
            return Err(refuse("its parent is not the folder of the removal record"));
        }
        // The record read the parent before work made the operation.
        if let Some(failed) = made_before(
            &parent,
            time_of(h.operation)?,
            "its parent was made after the removal began, so it is not the folder of the removal record",
            "the file system of its parent gives no birth time, so work cannot tell the parent from a new folder with the inode of the folder of the removal record",
        )
        .map_err(|e| cannot(parent_path, "read", e, held))?
        {
            return Err(refuse(failed));
        }
    }
    let folder = match rfs::openat(&parent, name.as_c_str(), writable::FOLDER, Mode::empty()) {
        Ok(folder) => folder,
        Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
            return Err(refuse("it is not a folder"));
        }
        Err(e) => {
            return Err(cannot(
                &path,
                "open the folder",
                std::io::Error::from(e),
                held,
            ))
        }
    };
    let (device, inode) = dev_ino(&folder).map_err(|e| cannot(&path, "read", e, held))?;
    match case {
        Case::HalfWay(h) => {
            let prior = identity(a)?;
            let recorded = (prior.directory.device, prior.directory.inode);
            if !checked(crate::identity::same_folder(
                prior,
                recorded,
                (device, inode),
            ))? {
                return Err(refuse(
                    "its device or inode is not that of the folder that the start made",
                ));
            }
            // The start made the folder before the task was finished.
            let finished = Uuid::parse_str(&h.record.finish_operation)
                .map_err(|_| "the finish operation of the record is not a UUID")?;
            if let Some(failed) = made_before(
                &folder,
                time_of(finished)?,
                "it was made after the task was finished, so it is not the folder that the start made",
                "its file system gives no birth time, so work cannot tell it from a new folder with the inode of the folder that the start made",
            )
            .map_err(|e| cannot(&path, "read", e, held))?
            {
                return Err(refuse(failed));
            }
        }
        Case::Retired(_) => {
            if device != parent_id.0 {
                return Err(refuse("it is on another device than its parent"));
            }
        }
    }
    if mount_root(&folder).map_err(|e| cannot(&path, "read", std::io::Error::from(e), held))? {
        return Err(refuse("it is a mount point"));
    }
    let common_dir = &identity(a)?.common_git_dir;
    match (
        case,
        rfs::statat(&folder, c".git", AtFlags::SYMLINK_NOFOLLOW),
    ) {
        (_, Err(rustix::io::Errno::NOENT)) => {}
        (Case::HalfWay(_), Ok(stat)) => {
            if let Some(failed) = left_by_git(&folder, &stat, common_dir)
                .map_err(|e| cannot(&path.join(".git"), "read", e, held))?
            {
                return Err(refuse(failed));
            }
        }
        (Case::Retired(_), Ok(_)) => return Err(refuse("it has a .git entry")),
        (_, Err(e)) => return Err(cannot(&path, "read", std::io::Error::from(e), held)),
    }
    let common = common_dir.to_str().ok_or("unsupported common path")?;
    if simple::registered_in(invocation, common, &path)? {
        return Err(refuse("Git of the common Git folder lists it"));
    }
    let mut found = Found {
        parent,
        folder,
        name,
        path,
        device,
        held,
        leftover: Leftover::default(),
    };
    found.leftover = found.list()?;
    Ok(found)
}

/// An entry of an open folder.
struct Entry {
    name: CString,
    folder: bool,
}

impl Found {
    /// The entries of the open folder `folder` at `path`, sorted by name.
    fn entries(&self, folder: &OwnedFd, path: &Path) -> Result<Vec<Entry>> {
        let read = |e: rustix::io::Errno| cannot(path, "read", std::io::Error::from(e), self.held);
        let mut found = Vec::new();
        for entry in rfs::Dir::read_from(folder).map_err(read)? {
            let entry = entry.map_err(read)?;
            let name = entry.file_name();
            if [c".", c".."].contains(&name) {
                continue;
            }
            let kind = match entry.file_type() {
                FileType::Unknown => FileType::from_raw_mode(
                    rfs::statat(folder, name, AtFlags::SYMLINK_NOFOLLOW)
                        .map_err(read)?
                        .st_mode,
                ),
                kind => kind,
            };
            found.push(Entry {
                name: CStr::to_owned(name),
                folder: kind == FileType::Directory,
            });
        }
        found.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(found)
    }

    /// Opens the folder `name` of the open folder `parent`; a folder on
    /// another device, or a mount point, refuses: work does not enter it.
    fn enter(&self, parent: &OwnedFd, name: &CStr, path: &Path) -> Result<OwnedFd> {
        let held = self.held;
        let folder = rfs::openat(parent, name, writable::FOLDER, Mode::empty())
            .map_err(|e| cannot(path, "open the folder", std::io::Error::from(e), held))?;
        let (device, _) = dev_ino(&folder).map_err(|e| cannot(path, "read", e, held))?;
        if device != self.device
            || mount_root(&folder)
                .map_err(|e| cannot(path, "read", std::io::Error::from(e), held))?
        {
            return Err(refused(
                &self.path,
                held,
                &format!(
                    "it holds {}, a folder on another device or a mount point",
                    path.display()
                ),
            ));
        }
        Ok(folder)
    }

    /// What the folder holds; it changes nothing.
    fn list(&self) -> Result<Leftover> {
        let mut leftover = Leftover::default();
        self.list_in(&self.folder, &self.path, Path::new(""), &mut leftover)?;
        Ok(leftover)
    }

    /// Lists the open folder `folder` at `path`, which is `relative` in the
    /// folder on disk again.
    fn list_in(
        &self,
        folder: &OwnedFd,
        path: &Path,
        relative: &Path,
        leftover: &mut Leftover,
    ) -> Result<()> {
        for entry in self.entries(folder, path)? {
            let name = std::ffi::OsStr::from_bytes(entry.name.to_bytes());
            let child = relative.join(name);
            leftover.count += 1;
            if leftover.paths.len() < SHOWN_PATHS {
                let mut shown = child.to_string_lossy().into_owned();
                if entry.folder {
                    shown.push('/');
                }
                leftover.paths.push(shown);
            }
            if entry.folder {
                let inner = self.enter(folder, &entry.name, &path.join(name))?;
                self.list_in(&inner, &path.join(name), &child, leftover)?;
            }
        }
        Ok(())
    }

    /// Deletes the folder and each entry in it, then checks that the name in
    /// the parent is gone. Returns what it deleted and how many folders got the
    /// write bit of the owner.
    pub(super) fn delete(self) -> Result<(Leftover, usize)> {
        let mut made_writable = 0;
        self.delete_in(&self.folder, &self.path, &mut made_writable)?;
        let gone = |e: rustix::io::Errno| {
            cannot(
                &self.path,
                "delete the folder",
                std::io::Error::from(e),
                self.held,
            )
        };
        // The name in the parent must still be the folder that the walk
        // emptied.
        let current = rfs::openat(
            &self.parent,
            self.name.as_c_str(),
            writable::FOLDER,
            Mode::empty(),
        )
        .map_err(gone)?;
        let read = |e| cannot(&self.path, "read", e, self.held);
        if dev_ino(&current).map_err(read)? != dev_ino(&self.folder).map_err(read)? {
            return Err(format!(
                "the folder {} was replaced during its delete; work deletes nothing in the new one{}",
                self.path.display(),
                suffix(self.held)
            ));
        }
        rfs::unlinkat(&self.parent, self.name.as_c_str(), AtFlags::REMOVEDIR).map_err(gone)?;
        match rfs::statat(
            &self.parent,
            self.name.as_c_str(),
            AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Err(rustix::io::Errno::NOENT) => {}
            Ok(_) => {
                return Err(format!(
                    "the folder {} is on disk again after its delete{}",
                    self.path.display(),
                    suffix(self.held)
                ))
            }
            Err(e) => return Err(gone(e)),
        }
        Ok((self.leftover, made_writable))
    }

    fn delete_in(&self, folder: &OwnedFd, path: &Path, made_writable: &mut usize) -> Result<()> {
        let held = self.held;
        *made_writable += writable::give_write_bit(folder).map_err(|e| {
            cannot(
                path,
                "give the write bit to the folder",
                std::io::Error::from(e),
                held,
            )
        })? as usize;
        for entry in self.entries(folder, path)? {
            let child = path.join(std::ffi::OsStr::from_bytes(entry.name.to_bytes()));
            let flags = if entry.folder {
                let inner = self.enter(folder, &entry.name, &child)?;
                self.delete_in(&inner, &child, made_writable)?;
                AtFlags::REMOVEDIR
            } else {
                AtFlags::empty()
            };
            rfs::unlinkat(folder, entry.name.as_c_str(), flags)
                .map_err(|e| cannot(&child, "delete", std::io::Error::from(e), held))?;
        }
        Ok(())
    }
}

/// A removal that Git stopped half way: the preview, or with `confirmed` the
/// delete of the rest, the check `absent` of the folder and its registration,
/// and the record of the removal, as Git would have made it.
pub(super) fn half_way(
    invocation: &Invocation,
    (store, guard, common): (
        &mut Store,
        &crate::checkout_guard::CheckoutGuard,
        &mut AllocationCommonLock,
    ),
    a: &Allocation,
    h: &journal::History,
    confirmed: bool,
    absent: impl FnOnce() -> Result<()>,
) -> Result<Report> {
    let found = find(invocation, a, Case::HalfWay(h))?;
    let roots = preserved(&h.record);
    if !confirmed {
        return Ok(Report {
            next_action: "Git stopped half way in an earlier removal of this checkout and left the files listed in leftover; removal deletes them; stop all agents and editors, then repeat with --confirm-stopped",
            leftover: Some(found.leftover),
            ..report(a.checkout, a.destination.clone(), roots, false)
        });
    }
    checked(common.revalidate(store))?;
    checked(guard.revalidate(store))?;
    let (leftover, made_writable) = found.delete()?;
    absent()?;
    checked(common.revalidate(store))?;
    let requested = h.record.delete_branch.clone();
    let branch = simple::reconcile(invocation, store, guard, a, h, requested)?;
    Ok(Report {
        branch,
        made_writable,
        leftover: Some(leftover),
        discarded: h.record.discarded.clone(),
        ..report(a.checkout, a.destination.clone(), roots, true)
    })
}

/// A retired checkout whose folder is on disk again: the preview, or with
/// `confirmed` the delete of the folder. The charge, the history and the
/// events of the checkout do not change.
pub(super) fn retired(
    invocation: &Invocation,
    a: &Allocation,
    h: &journal::History,
    confirmed: bool,
) -> Result<Report> {
    let found = find(invocation, a, Case::Retired(h))?;
    let record = &h.record;
    let roots = preserved(record);
    if !confirmed {
        return Ok(Report {
            charge_retained: false,
            next_action: "the folder of this removed checkout is on disk again with the files listed in leftover; removal deletes them; stop all agents and editors, then repeat with --confirm-stopped",
            leftover: Some(found.leftover),
            ..report(a.checkout, a.destination.clone(), roots, false)
        });
    }
    let (leftover, made_writable) = found.delete()?;
    let branch = simple::delete_branch(invocation, a, record, false)?;
    Ok(Report {
        branch,
        made_writable,
        leftover: Some(leftover),
        ..report(a.checkout, a.destination.clone(), roots, true)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// The folder `path`, open as `find` leaves it, with the device `device`.
    fn opened(path: &Path, device: Option<u64>) -> Found {
        let parent = rfs::openat(
            rfs::CWD,
            path.parent().unwrap(),
            writable::FOLDER,
            Mode::empty(),
        )
        .unwrap();
        let name = CString::new(path.file_name().unwrap().as_encoded_bytes()).unwrap();
        let folder =
            rfs::openat(&parent, name.as_c_str(), writable::FOLDER, Mode::empty()).unwrap();
        let own = dev_ino(&folder).unwrap().0;
        Found {
            parent,
            folder,
            name,
            path: path.to_path_buf(),
            device: device.unwrap_or(own),
            held: true,
            leftover: Leftover::default(),
        }
    }

    /// The walk deletes each entry, nested `.git` folders and read-only
    /// folders too, and a link, never what the link names.
    #[test]
    fn each_entry_goes_and_no_link_is_followed() {
        let temp = tempfile::tempdir().unwrap();
        let folder = temp.path().join("checkout");
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(folder.join("vendor/x/.git")).unwrap();
        std::fs::create_dir_all(folder.join("tmp/m")).unwrap();
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("keep"), "keep").unwrap();
        std::fs::write(folder.join("tmp/m/f"), "f").unwrap();
        std::os::unix::fs::symlink(&outside, folder.join("tmp/link")).unwrap();
        for read_only in ["tmp/m", "vendor/x/.git"] {
            std::fs::set_permissions(
                folder.join(read_only),
                std::fs::Permissions::from_mode(0o555),
            )
            .unwrap();
        }
        let found = opened(&folder, None);
        let leftover = found.list().unwrap();
        assert_eq!(leftover.count, 7);
        assert_eq!(
            leftover.paths,
            [
                "tmp/",
                "tmp/link",
                "tmp/m/",
                "tmp/m/f",
                "vendor/",
                "vendor/x/",
                "vendor/x/.git/"
            ]
        );
        let (_, made_writable) = Found { leftover, ..found }.delete().unwrap();
        assert_eq!(made_writable, 2);
        assert!(!folder.exists());
        assert_eq!(
            std::fs::read_to_string(outside.join("keep")).unwrap(),
            "keep"
        );
    }

    /// A mount point is told by its mount, not by its device: `/proc` is the
    /// root of a mount on each Linux, and a folder of a temporary folder is
    /// not.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_mount_point_is_known() {
        let open =
            |path: &Path| rfs::openat(rfs::CWD, path, writable::FOLDER, Mode::empty()).unwrap();
        assert!(mount_root(&open(Path::new("/proc"))).unwrap());
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir(temp.path().join("folder")).unwrap();
        assert!(!mount_root(&open(&temp.path().join("folder"))).unwrap());
    }

    /// The first ten paths are listed, and the count has each entry.
    #[test]
    fn the_first_ten_paths_are_listed() {
        let temp = tempfile::tempdir().unwrap();
        let folder = temp.path().join("checkout");
        std::fs::create_dir(&folder).unwrap();
        for n in 0..12 {
            std::fs::write(folder.join(format!("f{n:02}")), "x").unwrap();
        }
        let leftover = opened(&folder, None).list().unwrap();
        assert_eq!(leftover.count, 12);
        assert_eq!(leftover.paths.len(), 10);
        assert_eq!(leftover.paths[9], "f09");
    }

    /// A folder on a device other than that of the folder is not entered:
    /// the listing refuses, and the delete deletes nothing below it. A
    /// temporary folder has one device, so the walk here runs with another.
    #[test]
    fn a_folder_on_another_device_is_not_entered() {
        let temp = tempfile::tempdir().unwrap();
        let folder = temp.path().join("checkout");
        std::fs::create_dir_all(folder.join("mnt")).unwrap();
        std::fs::write(folder.join("mnt/keep"), "keep").unwrap();
        let other = |path: &Path| {
            let found = opened(path, None);
            let device = found.device.wrapping_add(1);
            Found { device, ..found }
        };
        for refused in [
            other(&folder).list().unwrap_err(),
            other(&folder).delete().unwrap_err(),
        ] {
            assert!(
                refused.contains(&format!(
                    "(it holds {}, a folder on another device or a mount point)",
                    folder.join("mnt").display()
                )),
                "{refused}"
            );
        }
        assert!(folder.join("mnt/keep").is_file());
    }
}
