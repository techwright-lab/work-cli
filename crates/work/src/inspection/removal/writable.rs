//! The write bit of the owner for each folder of a checkout, before Git
//! removes it. `git worktree remove` cannot delete an entry of a folder with no
//! write bit (a Go module cache makes each of its folders read-only): it stops
//! half way, after it deleted the registration, and leaves the folder with no
//! `.git`. Each removal gives that bit first, after its checks: on the path
//! of `simple.rs` after its intent, whose repeat continues; on the Linux path
//! before its intent, which allows no replay; a held release has no intent.
//!
//! The walk opens each folder relative to its parent with no link followed,
//! does not enter a folder on another device or a folder named `.git`, and
//! changes the mode of folders only, never of a file. The delete of a folder on
//! disk again (`leftover`) gives the bit with the same step.
use super::Result;
use rustix::fs::{self as rfs, Dev, FileType, Mode, OFlags};
use std::{
    ffi::{CStr, CString, OsStr},
    os::{fd::OwnedFd, unix::ffi::OsStrExt},
    path::{Path, PathBuf},
    rc::Rc,
};

/// How the walk opens a folder: no link followed.
pub(super) const FOLDER: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

fn cannot(path: &Path, what: &str, e: rustix::io::Errno) -> String {
    format!(
        "work cannot {what} the folder {} ({}); git worktree remove would stop half way in it; \
         give its owner read, enter and write (chmod u+rwx) or remove it, then run the same \
         command again; capacity held",
        path.display(),
        std::io::Error::from(e)
    )
}

/// Gives the write bit of the owner to each folder of `destination` (itself
/// included) that lacks it, and returns how many folders it changed. A folder
/// that work cannot open or change refuses with its path.
pub(super) fn make_writable(destination: &Path) -> Result<usize> {
    let top = rfs::openat(rfs::CWD, destination, FOLDER, Mode::empty())
        .map_err(|e| cannot(destination, "open", e))?;
    let device = rfs::fstat(&top)
        .map_err(|e| cannot(destination, "read", e))?
        .st_dev;
    walk(top, destination, device)
}

/// A folder that the walk still has to open: its name in its open parent.
struct Pending {
    parent: Rc<OwnedFd>,
    name: CString,
    path: PathBuf,
}

/// The walk from the open folder `top` at `path`; it enters only folders on
/// `device`.
fn walk(top: OwnedFd, path: &Path, device: Dev) -> Result<usize> {
    let mut changed = writable(&top, path)? as usize;
    // One open folder per level of the walk: a folder is opened when its turn
    // comes, and closed when its last child is done.
    let mut pending = children(Rc::new(top), path)?;
    while let Some(Pending { parent, name, path }) = pending.pop() {
        let folder = rfs::openat(&*parent, name.as_c_str(), FOLDER, Mode::empty())
            .map_err(|e| cannot(&path, "open", e))?;
        drop(parent);
        let stat = rfs::fstat(&folder).map_err(|e| cannot(&path, "read", e))?;
        if stat.st_dev != device {
            continue;
        }
        changed += writable(&folder, &path)? as usize;
        pending.extend(children(Rc::new(folder), &path)?);
    }
    Ok(changed)
}

/// Gives the open folder `folder` at `path` the write bit of the owner when it
/// lacks it; true when it did.
fn writable(folder: &OwnedFd, path: &Path) -> Result<bool> {
    give_write_bit(folder).map_err(|e| cannot(path, "give the write bit to", e))
}

/// Gives the open folder `folder` the write bit of the owner when it lacks
/// it; true when it did.
pub(super) fn give_write_bit(folder: &OwnedFd) -> rustix::io::Result<bool> {
    let mode = Mode::from_raw_mode(rfs::fstat(folder)?.st_mode);
    if mode.contains(Mode::WUSR) {
        return Ok(false);
    }
    rfs::fchmod(folder, mode | Mode::WUSR)?;
    Ok(true)
}

/// The folders in the open folder `folder` at `path`, except `.git`. A
/// symbolic link is no folder here.
fn children(folder: Rc<OwnedFd>, path: &Path) -> Result<Vec<Pending>> {
    let mut found = Vec::new();
    let entries = rfs::Dir::read_from(&*folder).map_err(|e| cannot(path, "read", e))?;
    for entry in entries {
        let entry = entry.map_err(|e| cannot(path, "read", e))?;
        let name = entry.file_name();
        if [c".", c"..", c".git"].contains(&name) {
            continue;
        }
        let child = path.join(OsStr::from_bytes(name.to_bytes()));
        let kind = match entry.file_type() {
            FileType::Unknown => FileType::from_raw_mode(
                rfs::statat(&*folder, name, rfs::AtFlags::SYMLINK_NOFOLLOW)
                    .map_err(|e| cannot(&child, "read", e))?
                    .st_mode,
            ),
            kind => kind,
        };
        if kind == FileType::Directory {
            found.push(Pending {
                parent: Rc::clone(&folder),
                name: CStr::to_owned(name),
                path: child,
            });
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn mode(path: &Path) -> u32 {
        std::fs::symlink_metadata(path).unwrap().mode() & 0o7777
    }
    fn chmod(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    /// Gives each folder below `dir` the write bit, so the temporary folder
    /// can go.
    fn release(dir: &Path) {
        chmod(dir, 0o755);
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if std::fs::symlink_metadata(&path).unwrap().is_dir() {
                release(&path);
            }
        }
    }

    /// A tree like a Go module cache: read-only folders and files.
    fn cache(root: &Path) -> Vec<PathBuf> {
        let folders = [
            "tmp",
            "tmp/gomod",
            "tmp/gomod/m",
            "tmp/gomod/m/sub",
            "tmp/gomod/n",
        ]
        .map(|f| root.join(f));
        for folder in &folders {
            std::fs::create_dir(folder).unwrap();
        }
        for file in ["tmp/gomod/m/sub/f", "tmp/gomod/n/g"] {
            std::fs::write(root.join(file), "x").unwrap();
            chmod(&root.join(file), 0o444);
        }
        for folder in folders[1..].iter().rev() {
            chmod(folder, 0o555);
        }
        folders.to_vec()
    }

    #[test]
    fn only_folders_get_the_write_bit_of_the_owner() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("checkout");
        std::fs::create_dir(&root).unwrap();
        let folders = cache(&root);
        chmod(&root, 0o500);
        assert_eq!(make_writable(&root).unwrap(), 5);
        assert_eq!(mode(&root), 0o700);
        assert_eq!(mode(&folders[0]), 0o755);
        for folder in &folders[1..] {
            assert_eq!(mode(folder), 0o755, "{}", folder.display());
        }
        for file in ["tmp/gomod/m/sub/f", "tmp/gomod/n/g"] {
            assert_eq!(mode(&root.join(file)), 0o444, "{file}");
        }
        assert_eq!(make_writable(&root).unwrap(), 0);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn no_link_is_followed() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("checkout");
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(root.join("tmp")).unwrap();
        std::fs::create_dir_all(outside.join("inner")).unwrap();
        chmod(&outside.join("inner"), 0o555);
        chmod(&outside, 0o555);
        std::os::unix::fs::symlink(&outside, root.join("tmp/link")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        assert_eq!(make_writable(&root).unwrap(), 0);
        assert_eq!(mode(&outside), 0o555);
        assert_eq!(mode(&outside.join("inner")), 0o555);
        // The destination itself is never a link either.
        let linked = temp.path().join("linked");
        std::os::unix::fs::symlink(&outside, &linked).unwrap();
        let refused = make_writable(&linked).unwrap_err();
        assert!(
            refused.contains(&format!("work cannot open the folder {}", linked.display())),
            "{refused}"
        );
        assert_eq!(mode(&outside), 0o555);
        release(&outside);
    }

    #[test]
    fn git_folders_are_not_entered() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("checkout");
        for git in [".git/objects", "vendor/x/.git/refs"] {
            std::fs::create_dir_all(root.join(git)).unwrap();
        }
        for git in [
            ".git/objects",
            ".git",
            "vendor/x/.git/refs",
            "vendor/x/.git",
        ] {
            chmod(&root.join(git), 0o555);
        }
        chmod(&root.join("vendor/x"), 0o555);
        assert_eq!(make_writable(&root).unwrap(), 1);
        assert_eq!(mode(&root.join("vendor/x")), 0o755);
        for git in [
            ".git/objects",
            ".git",
            "vendor/x/.git/refs",
            "vendor/x/.git",
        ] {
            assert_eq!(mode(&root.join(git)), 0o555, "{git}");
        }
        release(&root);
    }

    /// A folder on a device other than that of the walk is neither changed
    /// nor entered. A temporary folder has one device, so the walk here runs
    /// with another device than the one of its folders.
    #[test]
    fn a_folder_on_another_device_is_not_entered() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("checkout");
        std::fs::create_dir(&root).unwrap();
        let folders = cache(&root);
        let top = rfs::openat(rfs::CWD, &root, FOLDER, Mode::empty()).unwrap();
        let device = rfs::fstat(&top).unwrap().st_dev;
        assert_eq!(walk(top, &root, device.wrapping_add(1)).unwrap(), 0);
        for folder in &folders[1..] {
            assert_eq!(mode(folder), 0o555, "{}", folder.display());
        }
        release(&root);
    }

    /// A folder that work cannot change refuses with its path.
    #[test]
    fn a_folder_that_cannot_be_opened_refuses_with_its_path() {
        if rustix::process::geteuid().is_root() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("checkout");
        std::fs::create_dir_all(root.join("tmp/closed/inner")).unwrap();
        chmod(&root.join("tmp/closed"), 0o000);
        let refused = make_writable(&root).unwrap_err();
        assert!(
            refused.starts_with(&format!(
                "work cannot open the folder {} (",
                root.join("tmp/closed").display()
            )) && refused.ends_with("then run the same command again; capacity held"),
            "{refused}"
        );
        release(&root);
    }
}
