# work-cli

`work` manages Git worktrees for interactive agent tasks. Create or reuse a
checkout, run your agent there, then explicitly finish and remove it.

The interactive workflow is `start → status → finish → remove`. Agents run in your
terminal or editor. No process supervisor, capture service, background cleanup,
or remote-preservation configuration is required.

## Download the binary

The current release is v0.4.15. Its assets are on
[GitHub Releases](https://github.com/techwright-lab/work-cli/releases/tag/v0.4.15).
Each platform has a standalone binary and a `.sha256` checksum file. On Linux,
download both files to the current directory, then run the commands. On macOS,
the commands download both files.

Linux x86_64:

```sh
mkdir -p "$HOME/.local/bin"
sha256sum --check work-0.4.15-linux-x86_64.sha256 &&
  install -m 755 work-0.4.15-linux-x86_64 "$HOME/.local/bin/work" &&
  work --version
```

Linux arm64: the same commands with `linux-arm64` in place of `linux-x86_64`.
Releases from v0.4.10 publish `work-VERSION-linux-arm64`; v0.4.9 and earlier
have no Linux arm64 binary.

macOS on Apple Silicon:

```sh
base=https://github.com/techwright-lab/work-cli/releases/download/v0.4.15
curl -fLO "$base/work-0.4.15-macos-arm64" &&
  curl -fLO "$base/work-0.4.15-macos-arm64.sha256"
mkdir -p "$HOME/.local/bin"
shasum -a 256 -c work-0.4.15-macos-arm64.sha256 &&
  install -m 755 work-0.4.15-macos-arm64 "$HOME/.local/bin/work" &&
  work --version
```

The macOS binary is not signed or notarized. A file that curl downloads runs.
A file that a browser downloads has a quarantine attribute, and macOS blocks it.
Remove the attribute before you install the file:
`xattr -d com.apple.quarantine work-0.4.15-macos-arm64`.

Native `work setup` requires v0.3.0+.

**No repository clone, Rust or Python is required.** Keep Git installed as described
below. Standalone assets arrive with their tagged version after publication;
existing releases already include the native executable at `bin/work` inside their
release archive. A version-bump PR is not a published release.

Install the [agent skill](skills/work-cli/SKILL.md) directly from the binary:

```sh
work skill install          # ~/.agents/skills/work-cli
work skill install --all    # also ~/.claude/skills and ~/.codex/skills
```

Choose one command. The skill and its references are embedded: no Python, bundle
or repository checkout is needed. Registration is explicit, preserves unrelated
skills and keeps old snapshots. Reload your agent's skill catalog afterward.

The optional full bundle includes a Python `work-install` helper for managed
updates/rollback. See [download, install, update and release instructions](docs/distribution.md)
for direct binary updates, native skill registration and the optional helper. Preserve an
existing installation until its ownership/update method is known; do not overwrite
an installer-managed link with the direct-install command.

## Requirements and build

Requires Linux x86_64 or arm64 and **Git at `/usr/bin/git`**, or macOS on Apple
Silicon with Git. On macOS, use the Git from Xcode or the Command Line Tools, or
Homebrew Git. Source builds use Rust 1.98.1.
On macOS, `setup`, `start`, `status`, `finish` and `remove` work. Removal on macOS
uses Git's own check; see [Removal on macOS](#removal-on-macos).
Work uses the selected Git without a version minimum. Work was run with Git 2.48.1
to 2.56.0. `work doctor` warns when the selected Git is older than 2.48.1.

Version admission reads a `git version MAJOR.MINOR.PATCH` line. Vendor text after
the three numbers is accepted, for example ` (Apple Git-157)` or `.windows.1`.
Other output is refused as `UnsupportedGit`. Unsupported repository layouts are
still refused for each Git version.

### Repository layout

Work accepts a repository only in a layout that it has qualified, and refuses
each other layout. This is the limit of what was qualified. It is not a known
hazard of a refused layout.

- The repository is a normal clone. It has a main checkout, and its Git folder
  is `.git` in that checkout.
- `HEAD` of the main checkout names a commit. A branch and a detached `HEAD` are
  both accepted.
- A bare repository is refused. `setup` says `bare repositories are not
  supported`, and `start` says `repository not added`. Work identifies a
  repository by its main checkout, and removal on Linux reads the worktree
  registrations from the `.git` folder of that checkout. A bare repository has
  neither.

A caller that keeps one base clone for its worktrees, such as an automation,
makes a normal clone. Nobody works in its main checkout, so it costs disk space
only. `git checkout --detach origin/main` in the base clone gives it a `HEAD`
with no local branch to keep current.

Native packed stores may include validated `.rev` reverse indexes and
`objects/info/packs`. Standalone commit graphs and split commit-graph chains
are also admitted within the existing file/read limits, at most 64 layers and
4,096 total graph commits. Graphs require valid checksums, bounded known chunks,
exact chain/base bindings and native read-only verification against commit
objects. Ordinary proof commands disable commit-graph acceleration; verified
graph metadata never replaces object evidence. Bloom-filter/unknown graph
extensions, simultaneous standalone/nonempty split storage and stale extra
chain files hold. An ordinary empty graph directory is supported.

Reverse indexes must match their pack/index contents, checksums and offset
ordering; the pack list must exactly name the current packs. Unknown, stale,
malformed or replaced metadata still holds. This does not add support for
remote-HEAD symrefs, bitmaps, multi-pack indexes, Bloom-filter graph chunks,
cruft-pack mtimes or object alternates.

CI tests Git 2.55.0 and 2.56.0. Other versions are accepted, but they are not
claimed as tested. Version admission never substitutes for fresh repository,
object, preservation and removal safety checks.

Inspection keeps a 384 MiB aggregate read-accounting allowance. Exact internal
metadata queries, worktree listing included, reserve retained
administration/object-store bytes, without charging checkout payload they do
not scan. Object/status/ignore queries reserve administration plus payload.
The Git commands of both collections share one reservation: each pays only what
its envelope adds to the largest one so far, so an inspection charges the Git
folder and the checkout's files once, not once per command. Unknown argv keeps
the full repeated envelope. These conservative input estimates are not
measurements or kernel-enforced limits on Git's actual I/O.

The allowance comes from a test: a clean checkout the size of work-cli (27.5 MB
of files, a 7.7 MB Git folder), with eight checkouts of its repository, is
charged 180.5 MB. Each MB that the Git folder grows adds about 3 MB to the
charge, and each MB of tracked files about 5 MB. The allowance is twice that
charge, rounded up to a multiple of 128 MiB: it leaves room for one more jump
like work-cli's vendored SQLite and for about 2.5 years of work-cli's growth since
then. Large repositories can still hold at the existing
file/read/output/deadline limits.
The packaged binary requires glibc 2.36 or newer. Git is a separate prerequisite.
Tagged releases publish the qualified x86_64 executable, its full bundle and their
checksums. Smoke tests prove both contain identical binary bytes. They also
publish the arm64 executable and its checksum, built and tested in the same
qualification container on an arm64 runner; arm64 has no full bundle. Native
x86_64 and ARM64 CI builds are additional coverage, not supported release
artifacts.

Build and test in the disposable qualification container:

```sh
docker build -f tools/qualification/Dockerfile \
  -t work-cli-qualification:rust-1.98.1-git-2.55.0 .
tools/qualification/container.sh fetch --locked
tools/qualification/container.sh test --workspace --locked -- --test-threads=4
tools/qualification/container.sh clippy --workspace --all-targets --locked -- -D warnings
tools/qualification/container.sh -- tools/package-linux.sh
```

To exercise the same suite with Git 2.56.0, build the qualification image with
`--build-arg GIT_VERSION=2.56.0` and tag it
`work-cli-qualification:rust-1.98.1-git-2.56.0`, then prefix the container commands
with `WORK_QUALIFICATION_GIT_VERSION=2.56.0`. This test-only selector does not alter
the installed Git or the product's fixed `/usr/bin/git` executable.

Standalone executables, full bundles and SHA-256 checksums appear in `target/dist/`.
Install the executable directly or extract a bundle's `bin/work` onto your PATH. Nothing in these scripts installs a host binary
or uses a live work registry. Tests create their own disposable repositories.

For a source build on a supported host: `cargo build --release --locked -p work-cli`.

## Configure once

On v0.3.0+, `work setup` is the normal guided new-install path. It is not `init`,
a fullscreen UI, a shell bootstrap or a Python installer. In a terminal it collects
actor, repositories, root, store, registry, quotas, thresholds and skills, prints
the complete preview on stderr, and applies only after an explicit `yes` (default:
no). EOF or any other answer cancels the whole proposal with a nonzero exit. Final
JSON goes to stdout.

```sh
work setup
work setup --yes
work setup --dry-run
work setup --check
work setup --root /home/alice/projects/.worktrees --skills standard --yes
work setup --add-repository /home/alice/src/other --yes
```

Headless apply needs only `--yes`. The actor comes from Git: the part of the
global `user.email` before `@`, else `user.name`, lowercased, with characters
other than letters, digits, `.` and `_` replaced by `-`. Setup asks for the
actor only when Git has neither value; headless setup then needs `--actor`.
Repositories are optional: `work start` adds the repository it runs in.
`--dry-run` must not combine with `--yes`. `--check` is inspection-only and
rejects action flags. `--interactive` enables the same prompts on non-terminal
input. A terminal with `--yes` never prompts. `--yes` confirms a valid proposal;
it does not overwrite protected settings.
Discovery, defaults, existing-config limits, writer safety and the passive `-shm`
exception are in [download, install, update and release instructions](docs/distribution.md).

Setup creates the config, the approved root and empty storage parents. It does not
create store or registry endpoints, SQLite files, markers or checkouts. `start`
initializes them later; `status` does not. Setup does not allocate a task.

On v0.2.0, copy [examples/work.toml](examples/work.toml), replace its absolute
paths, and set `WORK_CONFIG` to that file; that release has no `work setup` and
no HOME fallback. Copying the example remains an advanced alternative on v0.3.0+.
Create the managed root first. Keep the store and registry outside repositories
and managed roots.

`work start` uses the Git repository that contains the current directory. Outside
a repository, a single configured repository is the default. A repository that is
not in the configuration is added to it on first use. A single configured root and
the top-level `actor` supply defaults; with multiple roots, pass `--root`.
`--actor` overrides the configured actor. Task names use letters, digits, `_`,
`-`, or `.`, with no leading dot/dash or consecutive dots.

Each checkout is created at `ROOT/REPOSITORY/TASK`, where `REPOSITORY` is the
repository's folder name. Checkouts recorded by earlier releases at `ROOT/TASK`
keep their paths.

## Daily workflow

On v0.3.0+, omit `WORK_CONFIG` to use default discovery. An empty `WORK_CONFIG`
disables discovery. The explicit export below remains valid on every supported
release, including v0.2.0.

```sh
export WORK_CONFIG=/absolute/path/to/work.toml
cd /home/alice/src/project
work start --task fix-login
# JSON reports the checkout UUID and destination. Keep these for recovery.
cd /home/alice/worktrees/project/fix-login
# Run your interactive agent or editor here; commit the changes you want to keep.

# Stop all agents and editors using this checkout, then leave it.
cd /home/alice/src/project
work status
work finish fix-login
work remove fix-login                    # preview; retains checkout and capacity
work remove fix-login --confirm-stopped  # explicit removal
work status --json
```

Repeating `start` for the same live task and actor reuses its checkout. A different
owner is never silently substituted. `finish` records completion once and retains
the worktree and its capacity charge. Task selectors must be unambiguous; use the
reported checkout UUID when necessary.

### Time limits of a start, and a held start

`start` runs `git worktree add`, the Git call that writes the whole tree, with a
limit of 600 seconds, the limit that removal uses. Each other Git call of a
start reads metadata and has a limit of 2 seconds. Work observes the source
before the add within 30 seconds, and the new checkout after the add within 30
seconds more: the time of the add counts toward neither.

When a start fails after it charged the checkout, for example when Git exceeds
its limit, the checkout is `held`: Work keeps its files, its record and its
charge, because it does not know what Git did. `status` shows the checkout with
`state` `held` and its `reason`. `finish` refuses it, and so does a `start` of
the same task, with the same or a new `--operation`. The charge counts against
`repository_limit` and `owner_limit`.

`remove` ends the charge of a held start only when the outcome is known again:

- the history shows that the checkout never became ready, so no caller and no
  writer had it, and it has no other lifecycle history;
- its folder and its Git registration are gone, or its folder holds no work: it
  is the checkout that the start made, its `HEAD` is the base commit, it has no
  per-worktree ref and no changed, untracked or ignored file, and its private
  Git folder holds only the files that removal accepts. Then
  `git worktree remove`, without force, deletes the folder and its
  registration. Or its folder is empty and Git does not list it: the start
  failed before Git wrote in it. The folder is a folder, not a link, its
  parent is the folder of the recorded path, and Work removes it with `rmdir`,
  which fails on a folder that is not empty. Work deletes nothing else of a
  held start. When the failed start left another folder or a registration
  (Git may have locked it), inspect it, keep what you need, and remove it
  yourself, for example with `git worktree remove --force --force PATH`;
- the operator confirms with `--confirm-stopped` that all agents and editors
  stopped.

`work remove TASK_OR_ID` previews; `work remove TASK_OR_ID --confirm-stopped`
retires the checkout with `outcome` `released` and ends its charge. The
allocation record stays, and the events of the checkout get an
`allocation_stage` event with `stage` `released`. The branch stays. The task
can start again. With `--delete-branch`, the branch goes after the folder and
the registration, before the charge ends, with the rule of a removal: Work
deletes it only when a preserved commit or a remote-tracking ref holds its tip.
A failed start leaves its branch at the base commit, so it goes when a
remote-tracking ref holds the base commit; otherwise it stays. A branch that
another worktree has checked out stays too: a `--reuse-branch` start of such a
branch fails at `git worktree add` and holds. The report shows `branch` with
`name`, `deleted` and, when the branch stays, `reason`. `--discard` and
`--no-preserve` do not apply to a held start.

A checkout that was ready, and that a later start or finish could not observe,
is `held` too. A caller or a writer can have used it, so its preview shows what
the release keeps and what it loses. `remove` releases it when its history has
only its start, its readiness and the heads that starts observed, then the hold;
any other lifecycle history (a finish, a writer, a run, a capture) is named in
the refusal and keeps the charge. Its folder and Git registration are gone, or
its folder is the checkout that the start made, on its branch, with no modified
or untracked file and only the private Git files that removal accepts. The
preview lists in `preserved_refs` the refs that keep `HEAD` and each
per-worktree ref, in `ignored_files` the ignored files that Git deletes, and in
`unpreserved_commits` the commits (up to ten, then `...`) that only the private
reflog or `ORIG_HEAD` name, which are lost with the private Git folder. Put a
commit that you need on a branch before you confirm. Then
`work remove UUID --confirm-stopped` creates the preserved refs, runs
`git worktree remove` without force, and ends the charge with `outcome`
`released`. A detached checkout, or one on another branch, keeps its charge
until its branch is checked out again.

Removal supports finished, ordinary interactive checkouts. It refuses dirty,
untracked, or ignored files (ignored files go when the caller gives
`--delete-ignored`, see "Callers with no person present"); unfinished tasks;
unknown private Git files; and historical supervised, adopted, capture, or
retirement state. Git writes `FETCH_HEAD` on a fetch and, with rerere on,
`MERGE_RR` on each commit and merge: removal accepts `FETCH_HEAD`, and `MERGE_RR` when it is empty. The
refusal names any other file of the private Git folder; inspect it, keep what
you need, delete it, and run the same command again. A repository whose host
turns rerere on in the global Git config can turn it off with
`git config rerere.enabled false`; removal accepts that setting. Keep the allocated
branch checked out: detached checkouts and branch changes are unsupported and
retain their work and charge. `work inspect UUID`
helps investigate content holds. There is no force flag or recursive fallback.

Before its first Git command in a checkout's folder, each removal checks that
the folder is the checkout of its store (Git, stopped at the folder by
`GIT_CEILING_DIRECTORIES`, finds its own `.git` with the recorded path and Git
folders, and the repository lists it); a folder that fails, for example one
whose `.git` is gone, refuses with `not_checkout`, and its files and the charge
stay.

Git cannot delete the entries of a folder with no write bit, for example the
read-only folders of a Go module cache: `git worktree remove` stops half way,
deletes the registration, and leaves the folder, often with no `.git`. So
after that check, before `git worktree remove`, each removal gives the write
bit of the owner to each folder of the checkout that lacks it, the folder
itself included. Work opens each folder relative to its parent and follows no
symbolic link, does not enter a folder on another device or a folder named
`.git`, and changes the mode of folders only, never of a file. The report gives
the count in `made_writable` (absent when 0). A folder that Work cannot open or
change refuses with its path before Git runs, and the charge stays; once the
folder is corrected, the same command completes the removal.

On Linux, the inspection also reads the repository's Git directory. It accepts
the symbolic ref `refs/remotes/<remote>/HEAD` that `git clone` writes. It refuses
other symbolic refs and hard-linked files. `git clone` of a local path hard-links
the object files, so removal from such a clone holds with `[Hardlink]`. Clone
with a `file://` URL or `--no-hardlinks`, or run `git repack -a -d` once in the
repository; the repack removes the hard links.

Removal keeps the branch and preserves HEAD and private reflog commit roots in
`refs/work-preserved/<checkout-uuid>/<object-id>`. A completed private commit
message is accepted only when its exact text is present in a preserved commit;
a draft message holds. These refs protect local work from ordinary Git garbage
collection. They are **local preservation, not a remote backup**. Push or back up
work separately. To revisit a retained branch, explicitly use `--reuse-branch`.

`--confirm-stopped` is your statement that writers have stopped. The CLI does not
prove that an editor or agent is gone. Its locks coordinate cooperating work-cli
commands; they do not contain arbitrary concurrent filesystem changes.

Capacity is released only after native Git removal and verified absence. If an
interruption leaves a recorded successful native result, repeat `remove` to
reconcile capacity.

A removal can also stop before Work records what Git did. `status` then shows
`removal outcome unknown`, and the checkout stays charged. Preview with
`work remove UUID`: it looks at the folder and at the Git registration, and
changes nothing. What you can do depends on what it finds:

- **The folder and the registration are gone.** Git removed the checkout. The
  preview says that the removal can be completed. `--confirm-stopped` proves
  the absence again, records the removal and ends the charge; Git is not asked
  to remove again. The branch stays, unless this command or the interrupted
  one has `--delete-branch` and its rule passes; a branch that another
  worktree has checked out stays too.
- **The folder is there and Git does not list it.** Git stopped half way; see
  below.

Each other state of an ordinary removal on Linux refuses with the code
`outcome_unknown`, keeps the charge, and names what was found. (On macOS, and
for a removal with `--discard` or `--delete-ignored`, repeat the command with
the same options: when Git still lists the folder that is there, the removal
runs again.)

- **The folder is there and Git lists it.** Git did not complete the removal.
  Inspect the folder, keep what you need, and remove it with
  `git worktree remove PATH`. Then run `work remove UUID --confirm-stopped`.
- **The folder is gone and Git still lists it.** If you moved the folder, move
  it back. If it is gone for good, remove the registration with
  `git worktree remove PATH`. Then run the same `work remove` command.
- **The proof of the absence is incomplete**, for example because a preserved
  ref is missing. The refusal names the check that failed. Fix the cause and
  run the same command again.

A reboot can give a file system another device number (Btrfs does). Work
compares the folders that a removal recorded by their inode, and by their device
too while the boot is that of the start. After a reboot since the start, another
device number is no change. The removal record has no boot of its own: when its
parent folder is on another device than the checkout had at its start, the
removal began after a reboot, a later one cannot be shown, and the device must
be equal.

Work deletes a folder at the destination that is no Git checkout any more in
two cases only, and runs no Git command in it:

- **Git stopped half way.** The removal recorded its intent, Git no longer
  lists the folder, and the folder is there with the files that Git could not
  delete. When its device and inode are those of the folder that the start
  made, and it was made before the task was finished, the preview lists the
  rest in `leftover` (a count and the first ten paths), and
  `--confirm-stopped` deletes it, checks its absence and records
  the removal, as Git would have. Git deletes the entries in the order in
  which the file system lists them, so the checkout's `.git` file can stay.
  It is part of the leftover, listed as each other entry, when it is a
  regular file (not a link or a folder) of one line `gitdir: PATH`, and PATH
  is directly below the folder `worktrees` of the checkout's common Git
  folder and is gone, because Git deleted the registration. Any other `.git`
  refuses.
- **A removed checkout's folder is on disk again.** When the parent of the
  destination is the folder of the removal record (device and inode, made
  before the removal began), the
  destination is a folder on the same device and no mount point, it has no
  `.git` entry, and Git does not list it, the preview lists it in
  `leftover`, and `--confirm-stopped` deletes it with `outcome` `removed`.
  The charge, the history and the events of the checkout do not change.

Work deletes each entry of the folder, follows no symbolic link, gives a
folder with no write bit that bit first (counted in `made_writable`), and
does not enter a folder on another device or a mount point. Any other folder
at the destination, for example a new folder where Git stopped half way, a
folder with another `.git`, or one whose parent was replaced, refuses with
`not_checkout` and stays.

A file system can give the inode of a deleted folder to a new folder at the
same path, so Work also reads the birth time of the folder (and of the
parent): a new folder has the time at which it was made, also with the old
inode. Work compares it with the time of the finish (and of the removal),
which the record holds in its operation. On a file system that gives no
birth time (for example ext4 with 128-byte inodes), Work cannot tell them
apart, and these two cases refuse with `not_checkout` too.

### Removal on macOS

On macOS, removal uses Git's own safety check in place of the Linux inspection.
Work runs `git worktree remove` without `--force`. Git refuses a checkout with
modified or untracked files. Work names these files and keeps the charge. Commit,
stash or delete them, then run the same command again.

Git deletes ignored files without a prompt. The preview lists them in
`ignored_files`, and removal with `--confirm-stopped` deletes them. A wholly
ignored directory is listed once, as `dir/`. Files that the user's global Git
excludes name (`core.excludesFile`, or `~/.config/git/ignore` when it is not
set) count as ignored, for example `.DS_Store`.

The branch stays in the repository. Work keeps a preserved ref,
`refs/work-preserved/<checkout-uuid>/<object-id>`, for the checkout's last commit
and for each commit that a per-worktree ref (`refs/worktree/*`, `refs/bisect/*`)
names.

If Git refuses the removal, or the removal stops before Work records the result,
fix the cause and run the same command again. Work checks the checkout and its
Git registration. If Git removed the checkout, Work releases the charge. If the
checkout is still present, Work runs the removal again with the same record.
A commit made in the checkout since then must be on a branch. If it is not, for
example after a commit on a detached HEAD, Work names it and keeps the charge.
Put it on a branch, then run the same command again. Work also refuses if the
checkout's identity or its finish record changed. If Git stopped half way and
left the folder, with no `.git` or with the `.git` file of a registration that
it deleted, Work deletes the rest as described above. Any other state keeps the
charge and you correct it by hand.

A per-worktree ref that names a tag is preserved through its commit. A
per-worktree ref that names no commit, for example a tree, refuses the removal.

## Callers with no person present

An automation runs the same commands with stdin from `/dev/null`. These options
are explicit statements of the caller. Without them, each command keeps the
behavior above.

- `start --branch NAME` takes each name that Git accepts for a branch, for
  example `team/fix/123`. Without `--branch`, the task names the branch.
- `start --reset-branch` sets an existing branch to `--base`, as
  `git worktree add -B` does, and creates a missing branch. Work first proves
  that each commit of the old branch tip is in `--base` or in a remote-tracking
  ref (`refs/remotes/*`). If a commit is in neither, Work refuses and names it.
  `--reset-branch` and `--reuse-branch` exclude each other.
- `start --destination PATH` puts the checkout at `PATH` in place of
  `ROOT/REPOSITORY/TASK`. `PATH` is inside a configured root, is absent or an
  empty folder, has no symbolic link, and is not inside another checkout or
  repository. A repeated `start` of a live task must name the same path.
- `start --ref TEXT` stores a reference of the caller on the checkout, for
  example `urn:foreman:run:42` or a session ID. Give it up to 16 times. Each
  value is 1 to 256 characters of `A-Z a-z 0-9 . _ - : / @ + = #`. Work does not
  read the values; `status --json` returns them in `refs`, in the given order.
  A repeated `start` of a live task gives the same values, or none.
- `remove --discard` is the caller's statement that local content can go. The
  preview lists it in `discarded`: changed and staged files (`tracked`),
  `untracked` and `ignored` files, and files of the caller in the checkout's
  private Git folder (`private_git`), each with a complete count and the first
  paths. With `--confirm-stopped --discard`, Work records that list in the
  removal event, then runs `git worktree remove --force`, on Linux and on macOS.
  Commits stay: the branch and the preserved refs keep them. A locked worktree
  still refuses. Repeat an interrupted removal with the same options.
- `remove --delete-ignored` is the caller's statement that the ignored files of
  the checkout are not work, for example a build folder of hard-linked files.
  On Linux, removal then takes Git's own check, as on macOS: Git refuses
  modified and untracked files (`dirty`, with their paths) and deletes the
  ignored files with the checkout, hard-linked ones too. The private Git folder
  holds only the files that removal accepts, or the removal refuses with
  `private_git`. The preview lists the ignored files in `ignored_files`, and in
  `unpreserved_commits` the commits (up to ten, then `...`) that only the
  private reflog or `ORIG_HEAD` name: the preserved refs keep HEAD and each
  per-worktree ref, and these are lost with the private Git folder. The report
  of the removal lists both again. The removal record keeps the statement;
  repeat an interrupted removal with the same options. On macOS ignored files
  go without the option, so it changes nothing there, and with `--discard` it
  adds nothing.
- `remove --delete-branch` deletes the checkout's local branch after Git removed
  the checkout, on Linux and on macOS. Work deletes it only when removal
  preserved its tip, or a preserved commit or a remote-tracking ref holds the
  tip, and names that tip to `git update-ref -d`. Otherwise the branch stays.
  The removal record keeps the request, and the report shows `branch` with
  `name`, `deleted` and, when the branch stays, `reason`. Repeat an interrupted
  removal with the same options.
- `remove --no-preserve` adds no `refs/work-preserved/...` ref. Work first
  proves that each commit to keep (HEAD and, on Linux without
  `--delete-ignored`, the private reflog commits) is on a remote-tracking ref, at the preview and again before the
  removal. If a commit is not, Work refuses and names it. The removal record
  keeps the statement, and `preserved_refs` is empty.
- `finish --outcome succeeded|failed|abandoned` records how the task ended.
  A plain `finish` records `succeeded`. `finish` and `status --json` show the
  outcome, and `remove` accepts each one. A repeated `finish` keeps the first
  outcome and refuses a different one. `remove` before `finish` names the
  command to run.
- `start`, `finish` and `remove` wait while another Work command holds the
  store lock or the lock of the same repository, up to `--wait SECONDS`
  (default 60, at most 3600). The command runs again after a short pause and
  holds no lock while it waits. When the limit expires, the refusal says
  `locked by another work command`; run the same command again (for `start`,
  with the same `--operation`). Another command on the same checkout still
  refuses at once.
- `status --json` has format version 1 (`schema_version`). A new field keeps
  the version; a removed or changed field raises it. The top level has
  `schema_version`, `host` (as `uname -n` gives it), `store` (the store folder,
  or `null`), `initialized`, `charged` and `checkouts`. Each checkout has
  `checkout`, `task`, `owner`, `actor`, `operation`, `repository`, `branch`,
  `base`, `base_commit`, `path`, `created_at`, `finished_at`, `removed_at`,
  `state`, `task_finished`, `outcome` (after `finish`), `charged`, `reason`,
  `next_action` and `refs` (when given). The times are UTC, from the events of
  the checkout; a time is `null` when the event is absent or an older Work
  wrote it. `removed_at` is the time of an interactive removal. `--live` shows
  only the checkouts that are not retired.
- `work events --json [--after N] [--limit COUNT]` prints the store's events
  after sequence `N`, oldest first, at most `COUNT` (default 100, at most 1000):
  `{"schema_version":1,"events":[...],"last":N}`. Each event has `sequence`,
  `at` (the UTC time, for example `2026-11-29T05:21:25.123Z`; `null` for an
  event that an older Work wrote), `type`, and the fields of its type. Give
  `last` as the next `--after`. Reading does not acknowledge or delete an
  event. The events of an archived checkout (see [Store size](#store-size)) are
  in the output too.
- When `start`, `finish` or `remove` refuses, it exits 1, keeps the text on
  stderr, and prints one JSON line on stdout: `command`, `outcome`
  (`refused`), `reason_code`, `reason` (the stderr text), `retry`, `operation`
  (for `start`), and `checkouts` (the
  charged checkouts, for `capacity`). `retry` is `true` when the same command
  can succeed later with no other change. The codes are `locked`, `in_flight`,
  `store_in_use` and `changed` (retry), and `store_too_large`, `not_found`,
  `unfinished`, `capacity`, `dirty`,
  `private_git`, `not_checkout`, `inspection_incomplete`, `outcome_unknown`,
  `collision`, `invalid_request`, `repository`, `config`, `outcome_conflict`
  and `held` (any other refusal).

## Store size

Work reads a store only while `store.sqlite`, its log `store.sqlite-wal` and the
index `store.sqlite-shm` together have at most 16 MiB. `work doctor` shows the
sizes, the limit and `used_percent` in `store_size`, also above the limit. Each
other command that uses the store refuses then. A command that refuses with words
says `store too large`, the three sizes, the limit and what to do. The historical
commands that print a JSON report (`verify-remote`, `audit-preservation`,
`approve`, `prepare-recovery`, `retire`) give only a reason code; `work status`
then says the rest.

SQLite writes each change to the log first. On Linux, SQLite moves the log into
`store.sqlite` by itself. On macOS, Work does it, with a full sync, before a
command writes and only when the log is above 4 MiB. When another process uses
the store at that time, the command continues and a later one moves the log. A
store that is above the limit because of its log is moved by the first command
that reads it, also `status` and `doctor`; its records do not change.

The history of old checkouts leaves the store by itself. After a `start`, a
`finish` or a `remove --confirm-stopped`, Work moves the rows of at most 16
checkouts to `store.archive.jsonl` in the store folder. A checkout leaves when
its removal is complete for three days. It stays when it is live or held, when
its removal is not complete, when it has a historical run or a quarantine, when
its folder is on disk again, when another command uses it, or when the store has
a consumer that acknowledges events and has not acknowledged each of its events.
When half of `store.sqlite` is free after that, Work writes the file again
without the free part.

The archive has one line of JSON for each checkout: `checkout`, `archived_at`,
and in `rows` each row of the store with each column. Work syncs the line before
it deletes the rows. To read the history of one checkout:

```sh
grep '"checkout":"UUID"' store.archive.jsonl | jq '.rows.outbox[].payload | fromjson'
```

Keep the archive beside its store and do not change it: `work events` reads it,
and `start` refuses an `--operation` that is in it. When Work cannot write the
archive, the rows stay in the store and the command itself is complete. It says
`old history of the store not archived` and why on stderr, and the next command
tries again. An archived checkout is not in `work status`, and `finish` and
`remove` say that no checkout matches it.

Each group of reads and writes of the store has a budget of 200,000 SQL steps and
500 ms. The check of the whole file at each open has only the time limit. A
command that the budget stops says `store SQL budget reached`. Four indexes keep
the reads of `start`, `finish` and `remove` short whatever the length of the
history. The first `start` or `finish` adds them to a store of an older Work,
when no other command has the store open and the file has room for them. They
change no record and not the schema version, so an older Work still uses the
store.

## Existing installations

Schema-17 state and historical commands remain available. Run a historical
command's explicit `--help` for its interface; those commands are outside the
interactive v0.1 release workflow. No state reset or conversion of old run history
is required. Use this version consistently for an authority while removing
checkouts; older binaries do not understand the new removal events.

The durable removal journal uses append-only lifecycle events in the existing
outbox. Acknowledging events does not delete them. Keep that journal and its
archive with the store; do not prune them. Work itself archives the old history
(see [Store size](#store-size)).

Apache-2.0. See [LICENSE](LICENSE).
