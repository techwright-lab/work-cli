use clap::{Parser, Subcommand};
use work_contract::SchemaVersion;

use crate::config::Config;

#[cfg(test)]
mod git_option_tests {
    use super::*;

    #[test]
    fn root_globals_preserve_private_and_sensitive_command_boundaries() {
        for args in [
            vec!["--git", "/private/selector", "__scope-child"],
            vec!["--git=/private/selector", "run"],
            vec!["--git", "/private/selector", "--", "recover"],
        ] {
            let argv: Vec<std::ffi::OsString> = args.iter().map(Into::into).collect();
            assert_eq!(command_args(&argv)[0], args[args.len() - 1]);
        }
        let args: Vec<std::ffi::OsString> = ["--git", "run", "skill", "install"]
            .into_iter()
            .map(Into::into)
            .collect();
        assert_eq!(command_args(&args)[0], "skill");
    }

    #[test]
    fn global_git_is_accepted_before_or_after_subcommands_without_qualification() {
        for argv in [
            vec!["work", "--git", "/missing/git", "skill", "install"],
            vec!["work", "skill", "--git=/missing/git", "install"],
            vec!["work", "skill", "install", "--git", "/missing/git"],
        ] {
            assert_eq!(
                Cli::try_parse_from(argv).unwrap().git,
                Some("/missing/git".into())
            );
        }
    }
}

#[derive(Parser)]
#[command(
    name = "work",
    version,
    about = "Worktrees for interactive agent tasks",
    long_about = "Create or reuse a task worktree, run your agent there, then explicitly finish and remove it. Linux-first; help and status are read-only."
)]
struct Cli {
    /// Absolute Git executable; invocation-only except confirmed setup proposals
    #[arg(long, global = true, value_name = "ABSOLUTE_PATH")]
    git: Option<std::path::PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Terminal capture journal reconciliation only; no runtime or task authority
    #[command(version, propagate_version = true, hide = true)]
    Capture {
        #[command(subcommand)]
        command: crate::capture_cli::Command,
    },
    /// Child metadata only: no launch, writer permission or automatic handoff
    #[command(version, propagate_version = true, hide = true)]
    Participant {
        #[command(subcommand)]
        command: crate::participant_cli::Command,
    },
    /// Adopted declarations only: no process control, Git identity or automatic handoff
    #[command(hide = true)]
    Adopt {
        #[command(subcommand)]
        command: crate::adopted::Command,
    },
    /// Install embedded agent instructions without Python or a source checkout
    Skill {
        #[command(subcommand)]
        command: SkillCommand,
    },
    /// Guided or headless configuration without initializing Work authority
    Setup(crate::setup::SetupArgs),
    /// Reserve and create a configured checkout; does not launch a writer
    Start {
        #[command(flatten)]
        request: crate::allocate::Start,
        #[command(flatten)]
        wait: Wait,
    },
    /// Preview removal of a finished interactive checkout; branches are retained
    Remove {
        #[arg(value_name = "task-or-checkout-id")]
        checkout: String,
        /// Confirm that all agents, editors and other writers have stopped
        #[arg(long)]
        confirm_stopped: bool,
        /// Delete changed, untracked and ignored files; the removal record lists them
        #[arg(long)]
        discard: bool,
        /// Delete the local branch after removal when a preserved commit or a remote-tracking ref holds its tip
        #[arg(long)]
        delete_branch: bool,
        /// Add no preserved ref; refuse unless each commit to keep is on a remote-tracking ref
        #[arg(long)]
        no_preserve: bool,
        /// State that the ignored files are not work: Git deletes them with the checkout; modified and untracked files still refuse
        #[arg(long)]
        delete_ignored: bool,
        #[command(flatten)]
        wait: Wait,
    },
    /// Observe checkout content; no deletion permission. Only --record writes provenance
    Inspect {
        #[arg(value_name = "checkout-id", value_parser = crate::inspection::parse_checkout)]
        checkout: uuid::Uuid,
        #[arg(long)]
        record: bool,
    },
    /// Observe configured remote ancestry once; no recording or retirement authority
    #[command(hide = true)]
    VerifyRemote {
        #[arg(value_name = "checkout-uuidv7", value_parser = crate::inspection::parse_checkout)]
        checkout: uuid::Uuid,
    },
    /// Audit configured preservation and additional local work; never retirement authority
    #[command(hide = true)]
    AuditPreservation {
        #[arg(value_name = "checkout-uuidv7", value_parser = crate::inspection::parse_checkout)]
        checkout: uuid::Uuid,
    },
    /// Two explicit adopted observations and operator assertion; never OS or retirement authority
    #[command(hide = true)]
    Approve {
        #[command(subcommand)]
        command: crate::inspection::ApprovalCommand,
    },
    /// Create local recovery-ref protection; never remote backup or retirement authority
    #[command(hide = true)]
    PrepareRecovery {
        #[arg(value_name = "checkout-uuidv7", value_parser = crate::inspection::parse_checkout)]
        checkout: uuid::Uuid,
        /// Required together with --operation before any ref or receipt mutation
        #[arg(long)]
        create: bool,
        /// Caller-selected operation identity, never caller-supplied evidence
        #[arg(long, value_parser = crate::inspection::parse_checkout)]
        operation: Option<uuid::Uuid>,
    },
    /// Persistent retirement intent fence; never move, delete or live activation
    #[command(hide = true)]
    Retire {
        #[command(subcommand)]
        command: RetireCommand,
    },
    /// Mark the task finished; retain checkout and charge until explicit removal
    Finish {
        #[arg(value_name = "task-or-checkout-id")]
        checkout: String,
        /// How the task ended; each outcome permits removal [default: succeeded]
        #[arg(long, value_enum)]
        outcome: Option<crate::finish::Outcome>,
        #[command(flatten)]
        wait: Wait,
    },
    /// Run an explicitly attributed command in a verified allocated checkout
    #[command(hide = true)]
    Run(crate::supervisor::Run),
    /// Show lifecycle status without changing state
    Status {
        #[arg(long)]
        json: bool,
        /// Show only the checkouts that are not retired
        #[arg(long)]
        live: bool,
        /// Historical UUIDv7 metadata only; runtime is NOT INSPECTED
        #[arg(long)]
        run: Option<uuid::Uuid>,
    },
    /// Print the store's events after a sequence number, oldest first; reading changes nothing
    Events {
        /// Print only events with a greater sequence number
        #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(i64).range(0..))]
        after: i64,
        /// Most events to print
        #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u64).range(1..=1000))]
        limit: u64,
        #[arg(long)]
        json: bool,
    },
    /// Try fresh full-roster supervised writer handoff; never launch, signal, finish or uncharge
    #[command(hide = true)]
    Recover {
        #[arg(value_name = "run-id")]
        run: uuid::Uuid,
    },
    /// Bounded read-only inventory; no initialization, repair or enforcement
    Doctor {
        #[arg(long)]
        json: bool,
        #[arg(long = "repository")]
        repositories: Vec<std::path::PathBuf>,
        #[arg(long = "managed-root")]
        roots: Vec<std::path::PathBuf>,
        #[arg(long)]
        store_dir: Option<std::path::PathBuf>,
        #[arg(long)]
        trusted_registry: Option<std::path::PathBuf>,
    },
}

#[derive(clap::Args)]
struct Wait {
    /// Seconds to wait while another work command holds a lock
    #[arg(long = "wait", value_name = "SECONDS", default_value_t = 60,
          value_parser = clap::value_parser!(u64).range(0..=3600))]
    seconds: u64,
}
impl Wait {
    /// Repeats `attempt` while it fails on a lock of another Work command, up
    /// to the limit. Between attempts this process holds no lock. Each command
    /// that waits fails on a lock only before it writes, or resumes its own
    /// recorded operation on the repeat.
    fn attempt<T, E>(
        &self,
        busy: impl Fn(&E) -> bool,
        mut attempt: impl FnMut() -> Result<T, E>,
    ) -> Result<T, E> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(self.seconds);
        let mut pause = std::time::Duration::from_millis(50);
        let mut told = false;
        loop {
            match attempt() {
                Err(error) if busy(&error) => {
                    let now = std::time::Instant::now();
                    if now >= deadline {
                        return Err(error);
                    }
                    if !told {
                        eprintln!(
                            "waiting up to {} s for another work command to release its lock",
                            self.seconds
                        );
                        told = true;
                    }
                    std::thread::sleep(pause.min(deadline - now));
                    pause = (pause * 2).min(std::time::Duration::from_secs(1));
                }
                other => return other,
            }
        }
    }
    fn refusal(&self) -> String {
        format!(
            "{} (waited {} s); run the same command again",
            crate::inspection::removal::LOCKED,
            self.seconds
        )
    }
}
// Only the store and repository locks are waited on. Another command on the
// same checkout ("operations in flight") still refuses at once.
const NOT_FOUND: &str = "no single checkout matches";
/// The selector is not repeated: a mistyped argument can be a secret.
fn not_found() -> String {
    format!("{NOT_FOUND} the given task or ID; see work status")
}
/// Archives one step of old history after a command that succeeded. A failure
/// stops only this step: the history stays in the store, and the next command
/// tries again.
fn trim_history() {
    let trimmed = Config::load()
        .map_err(|e| e.to_string())
        .and_then(|config| {
            crate::archive::trim(&config).map_err(|e| match e {
                crate::store::StoreError::Io(e) => e.to_string(),
                e => e.to_string(),
            })
        });
    if let Err(reason) = trimmed {
        eprintln!(
            "old history of the store not archived in {}: {reason}; this command is complete, and a later one tries again",
            crate::archive::FILE
        );
    }
}
fn start_busy(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::WouldBlock
}
fn store_busy(error: &crate::store::StoreError) -> bool {
    matches!(error, crate::store::StoreError::Io(e) if e.kind() == std::io::ErrorKind::WouldBlock)
}

#[derive(Subcommand)]
enum SkillCommand {
    /// Register the bundled skill in ~/.agents/skills; preserves unrelated targets
    Install {
        /// Also register in ~/.claude/skills and ~/.codex/skills
        #[arg(long)]
        all: bool,
    },
}

// Only root global selectors precede the command. Do not search arbitrary argv:
// delegated commands and selector values may themselves spell Work commands.
fn command_args(mut args: &[std::ffi::OsString]) -> &[std::ffi::OsString] {
    loop {
        match args.first() {
            Some(arg) if arg == "--git" => {
                if args.len() < 2 {
                    return &[];
                }
                args = &args[2..];
            }
            Some(arg) if arg.as_encoded_bytes().starts_with(b"--git=") => args = &args[1..],
            Some(arg) if arg == "--" => return &args[1..],
            _ => return args,
        }
    }
}

/// Parse arguments and dispatch. Help/version parsing is read-only.
pub fn run() {
    // Parse the private entry point without Clap diagnostics echoing sensitive argv.
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    #[cfg(target_os = "macos")]
    refuse_incomplete_native_command(&args);
    let private_args = command_args(&args);
    if private_args.first().is_some_and(|a| a == "__scope-child") {
        #[cfg(not(target_os = "macos"))]
        if private_args.len() >= 5 && private_args[1] == "--context" && private_args[3] == "--" {
            let _ =
                crate::scope_child::run(std::path::Path::new(&private_args[2]), &private_args[4..]);
        }
        eprintln!("scope child held");
        std::process::exit(1);
    }
    dispatch_public(&args);
}

// Refuse before parsing identifiers or touching config/context/history. Never echo argv.
// These are development-build boundaries, not implemented Darwin capabilities.
#[cfg(target_os = "macos")]
fn refuse_incomplete_native_command(args: &[std::ffi::OsString]) {
    match command_args(args).first().and_then(|arg| arg.to_str()) {
        Some("__scope-child" | "run" | "recover") => {
            eprintln!("execution/supervision unsupported on macOS; no runtime action taken");
            std::process::exit(1);
        }
        Some(
            "inspect" | "verify-remote" | "audit-preservation" | "prepare-recovery" | "approve"
            | "retire" | "capture" | "participant" | "adopt",
        ) => {
            eprintln!(
                "native backend incomplete; managed operation refused before authority access"
            );
            std::process::exit(1);
        }
        _ => {}
    }
}

/// Shared public argv boundary; the private scope-child entry remains in `run`.
pub(crate) fn dispatch_public(args: &[std::ffi::OsString]) {
    #[cfg(target_os = "macos")]
    refuse_incomplete_native_command(args);
    let argv = std::iter::once(std::ffi::OsString::from("work")).chain(args.iter().cloned());
    let cli = if command_args(args).first().is_some_and(|a| {
        a == "capture"
            || a == "inspect"
            || a == "verify-remote"
            || a == "audit-preservation"
            || a == "prepare-recovery"
            || a == "approve"
            || a == "finish"
            || a == "run"
            || a == "recover"
            || a == "status"
            || a == "adopt"
            || a == "participant"
            || a == "retire"
            || a == "remove"
    }) {
        match Cli::try_parse_from(argv) {
            Ok(cli) => cli,
            Err(error)
                if matches!(
                    error.kind(),
                    clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
                ) =>
            {
                error.exit()
            }
            Err(_) => {
                eprintln!("invalid command arguments; see work --help (delegate argv requires --)");
                std::process::exit(2);
            }
        }
    } else {
        Cli::parse_from(argv)
    };
    let git_override = cli.git;
    let invocation = crate::git::GitInvocation::unconfigured(git_override.clone());
    match cli.command {
        Command::Setup(mut args) => {
            args.git_path = git_override;
            crate::setup::command(args)
        }
        Command::Skill {
            command: SkillCommand::Install { all },
        } => match crate::skill_install::install(all) {
            Ok(report) => println!(
                "{}",
                serde_json::to_string(&report).expect("skill report serialization")
            ),
            Err(reason) => {
                eprintln!("skill installation held: {reason}; no Work authority modified");
                std::process::exit(1);
            }
        },
        Command::Remove {
            checkout,
            confirm_stopped,
            discard,
            delete_branch,
            no_preserve,
            delete_ignored,
            wait,
        } => {
            let locked = |reason: &String| reason == crate::inspection::removal::LOCKED;
            let result = wait
                .attempt(locked, || {
                    let config = Config::load().map_err(|e| e.to_string())?;
                    let id =
                        crate::interactive::resolve(&config, &checkout).map_err(|e| match e {
                            crate::store::StoreError::Invalid => not_found(),
                            e => e.to_string(),
                        })?;
                    crate::inspection::removal::command(
                        &invocation,
                        &config,
                        id,
                        crate::inspection::removal::Options {
                            confirmed: confirm_stopped,
                            discard,
                            delete_branch,
                            no_preserve,
                            delete_ignored,
                        },
                    )
                })
                .map_err(|reason| {
                    if locked(&reason) {
                        wait.refusal()
                    } else {
                        reason
                    }
                });
            match result {
                Ok(report) => {
                    println!(
                        "{}",
                        serde_json::to_string(&report).expect("removal serialization")
                    );
                    if confirm_stopped {
                        trim_history();
                    }
                }
                Err(reason) => crate::refusal::Refusal::new(
                    "remove",
                    format!("remove held: {reason}; inspect status; no force or automatic retry"),
                )
                .exit(),
            }
        }
        Command::Capture { command } => {
            let result = Config::load_capture_authority()
                .map_err(|_| crate::store::StoreError::Unsafe)
                .and_then(|config| {
                    crate::capture_cli::command_with_git(&invocation, &config, command)
                });
            match result {
                Ok(report) => {
                    println!(
                        "{}",
                        serde_json::to_string(&report).expect("capture serialization")
                    );
                    if report.is_held() {
                        std::process::exit(1);
                    }
                }
                Err(crate::store::StoreError::UpgradeRequired) => {
                    eprintln!("capture held: authority schema upgrade required; result unknown");
                    std::process::exit(1);
                }
                Err(error) => {
                    eprintln!(
                        "capture held: {}; result unknown",
                        limit_or(&error, "invalid_metadata_or_existing_authority")
                    );
                    std::process::exit(1);
                }
            }
        }
        Command::Participant { command } => {
            let result = Config::load()
                .map_err(|_| crate::store::StoreError::Unsafe)
                .and_then(|config| crate::participant_cli::command(&config, command));
            match result {
                Ok(report) => {
                    println!(
                        "{}",
                        serde_json::to_string(&report).expect("participant serialization")
                    );
                    if report.is_held() {
                        std::process::exit(1);
                    }
                }
                Err(error) => {
                    eprintln!(
                        "participant refused: {}; no execution permission",
                        limit_or(&error, "invalid_metadata_or_existing_authority; inspect explicit root/child context and current schema")
                    );
                    std::process::exit(1);
                }
            }
        }
        Command::Adopt { command } => {
            let result = Config::load()
                .map_err(|_| crate::store::StoreError::Unsafe)
                .and_then(|config| crate::adopted::command_with_git(&invocation, &config, command));
            match result {
                Ok(report) => println!("{report}"),
                Err(error) => {
                    eprintln!(
                        "adopted declaration refused/unknown; {}; no runtime authority granted",
                        limit_or(
                            &error,
                            "inspect explicit IDs, existing authority and held lease"
                        )
                    );
                    std::process::exit(1);
                }
            }
        }
        Command::Start { request, wait } => {
            eprintln!(
                "allocation operation: {} (retain for retries)",
                request.operation
            );
            let result = wait.attempt(start_busy, || {
                let mut request = request.clone();
                let mut document =
                    crate::config::ConfigDocument::load().map_err(std::io::Error::other)?;
                let mut config = document.execution().map_err(std::io::Error::other)?;
                if request.repository.is_none() {
                    let git = crate::git::GitInvocation::new(
                        git_override.clone(),
                        config.git_path.clone(),
                    );
                    request.repository = crate::setup::current_repository(&git).or_else(|| {
                        (config.repositories.len() == 1).then(|| config.repositories[0].clone())
                    });
                }
                if let Some(repository) = &request.repository {
                    if !config.repositories.contains(repository) {
                        crate::setup::add_repository_for_start(repository).map_err(|reason| {
                            std::io::Error::other(format!("repository not added: {reason}"))
                        })?;
                        eprintln!("added repository: {}", repository.display());
                        document =
                            crate::config::ConfigDocument::load().map_err(std::io::Error::other)?;
                        config = document.execution().map_err(std::io::Error::other)?;
                    }
                }
                if request.root.is_none() && config.roots.len() == 1 {
                    request.root = config.roots.first().cloned();
                }
                if request.actor.is_none() {
                    request.actor = document.default_actor().map_err(std::io::Error::other)?;
                }
                crate::allocate::start_with_git(&invocation, &config, request)
            });
            match result {
                Ok(a) => {
                    println!(
                        "{}",
                        serde_json::to_string(&a).expect("allocation serialization")
                    );
                    trim_history();
                }
                Err(e) => {
                    let reason = if start_busy(&e) {
                        format!(
                            "start refused: {}; keep the same --operation UUID",
                            wait.refusal()
                        )
                    } else {
                        format!(
                            "start refused: {e}; inspect WORK_CONFIG and held allocations; retry with the same --operation UUID"
                        )
                    };
                    let mut refusal = crate::refusal::Refusal {
                        operation: Some(request.operation),
                        ..crate::refusal::Refusal::new("start", reason)
                    };
                    if matches!(
                        e.get_ref()
                            .and_then(|e| e.downcast_ref::<crate::store::StoreError>()),
                        Some(crate::store::StoreError::Capacity)
                    ) {
                        refusal.reason_code = "capacity";
                        if let Some(status) = Config::load()
                            .ok()
                            .and_then(|config| crate::interactive::status(&config, true).ok())
                        {
                            for row in status.checkouts.into_iter().filter(|row| row.charged) {
                                eprintln!(
                                    "charged checkout: {} task={} owner={} path={}; next: {}",
                                    row.checkout,
                                    row.task,
                                    row.owner,
                                    row.path.display(),
                                    row.next_action
                                );
                                refusal.checkouts.push(crate::refusal::Charged {
                                    checkout: row.checkout,
                                    task: row.task,
                                    path: row.path,
                                    next_action: row.next_action,
                                });
                            }
                        }
                    }
                    refusal.exit()
                }
            }
        }
        Command::Inspect { checkout, record } => {
            let result = crate::inspection::configured_report(&invocation, checkout, record);
            match result {
                Ok(report) => {
                    println!(
                        "{}",
                        serde_json::to_string(&report).expect("inspection summary serialization")
                    );
                    if report.is_held() {
                        std::process::exit(1);
                    }
                }
                Err(error) => {
                    eprintln!(
                        "inspection unavailable: {}; no deletion permission",
                        limit_or(&error, "invalid policy or existing authority")
                    );
                    std::process::exit(1);
                }
            }
        }
        Command::VerifyRemote { checkout } => {
            let report = crate::inspection::verify_remote_with_git(&invocation, checkout);
            println!(
                "{}",
                serde_json::to_string(&report).expect("remote observation serialization")
            );
            if !report.observed() {
                std::process::exit(1);
            }
        }
        Command::AuditPreservation { checkout } => {
            let report = crate::inspection::audit_preservation_with_git(&invocation, checkout);
            println!(
                "{}",
                serde_json::to_string(&report).expect("preservation audit serialization")
            );
            if !report.observed() {
                std::process::exit(1);
            }
        }
        Command::Approve { command } => {
            let report = match command {
                crate::inspection::ApprovalCommand::Begin { checkout } => {
                    crate::inspection::approve_begin_with_git(&invocation, checkout)
                }
                crate::inspection::ApprovalCommand::Confirm {
                    checkout,
                    observation,
                    assert_quiescent,
                } => crate::inspection::approve_confirm_with_git(
                    &invocation,
                    checkout,
                    observation,
                    assert_quiescent,
                ),
            };
            println!(
                "{}",
                serde_json::to_string(&report).expect("approval summary serialization")
            );
            if !report.recorded() {
                std::process::exit(1);
            }
        }
        Command::PrepareRecovery {
            checkout,
            create,
            operation,
        } => {
            let report = match (create, operation) {
                (true, Some(operation)) => {
                    crate::inspection::prepare_recovery_with_git(&invocation, checkout, operation)
                }
                _ => crate::inspection::prepare_recovery_refused(checkout),
            };
            println!(
                "{}",
                serde_json::to_string(&report).expect("recovery preparation serialization")
            );
            if !report.prepared() {
                std::process::exit(1);
            }
        }
        Command::Finish {
            checkout,
            outcome,
            wait,
        } => {
            let result = wait.attempt(store_busy, || {
                Config::load()
                    .map_err(|_| crate::store::StoreError::Unsafe)
                    .and_then(|config| {
                        let id = crate::interactive::resolve_finish(&config, &checkout).map_err(
                            |e| match e {
                                crate::store::StoreError::Invalid => {
                                    crate::store::StoreError::Io(std::io::Error::other(not_found()))
                                }
                                e => e,
                            },
                        )?;
                        crate::finish::finish_with_git(
                            &invocation,
                            &config,
                            id,
                            outcome.unwrap_or_default(),
                        )
                    })
            });
            match result {
                Ok(report) => {
                    if outcome.is_some_and(|outcome| outcome != report.outcome) {
                        crate::refusal::Refusal::new(
                                "finish",
                                format!(
                                    "finish refused: the task was finished earlier with outcome {}; the record keeps it",
                                    report.outcome.name()
                                ),
                            )
                        .exit()
                    }
                    println!(
                        "{}",
                        serde_json::to_string(&report).expect("finish serialization")
                    );
                    trim_history();
                    if report.is_held() {
                        std::process::exit(1);
                    }
                }
                Err(error) => {
                    let reason = match &error {
                        e if store_busy(e) => {
                            format!("finish refused: {}; tree and charge retained", wait.refusal())
                        }
                        crate::store::StoreError::Io(e) if e.to_string().starts_with(NOT_FOUND) => {
                            format!("finish refused: {e}")
                        }
                        crate::store::StoreError::OperationsInFlight => {
                            "finish refused: checkout operations in flight; tree and charge retained".into()
                        }
                        e if says_limit(e) => {
                            format!("finish refused: {error}; tree and charge retained")
                        }
                        _ => "finish refused: invalid existing authority, identity or writer context; tree and charge retained; work status says more".into(),
                    };
                    crate::refusal::Refusal::new("finish", reason).exit()
                }
            }
        }
        Command::Run(request) => {
            eprintln!("run: {} (retain --run-id for retries)", request.run_id);
            let result = if request.attribution.is_some() {
                crate::config::ConfigDocument::load()
                    .map_err(|_| std::io::Error::other("invalid configuration"))
                    .and_then(|document| {
                        crate::supervisor::command_off_document_with_git(
                            &invocation,
                            &document,
                            request,
                        )
                    })
            } else {
                Config::load()
                    .map_err(|_| std::io::Error::other("invalid configuration"))
                    .and_then(|config| {
                        crate::supervisor::command_with_git(&invocation, &config, request)
                    })
            };
            match result {
                Ok(code) => std::process::exit(code),
                Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {
                    eprintln!(
                        "interactive TTY/job-control unsupported; use non-terminal protocol stdio; no delegate launched"
                    );
                    std::process::exit(1);
                }
                Err(error) => {
                    let other = "inspect lease and run journal";
                    let cause = error
                        .get_ref()
                        .and_then(|e| e.downcast_ref())
                        .map_or_else(|| other.into(), |error| limit_or(error, other));
                    eprintln!(
                        "run held/refused; {cause}; retry only with the same --run-id; historical bindings cannot be restored"
                    );
                    std::process::exit(1);
                }
            }
        }
        Command::Status {
            run: None,
            json,
            live,
        } => print_status(json, live),
        Command::Events { after, limit, json } => print_events(after, limit, json),
        Command::Status { run: Some(run), .. } => {
            let result = Config::load()
                .map_err(|_| crate::store::StoreError::Unsafe)
                .and_then(|config| crate::run_recovery::command_status(&config, run));
            match result {
                Ok(report) => println!(
                    "{}",
                    serde_json::to_string_pretty(&report).expect("status serialization")
                ),
                Err(crate::store::StoreError::UpgradeRequired) => {
                    eprintln!("historical status unknown: authority schema upgrade required");
                    std::process::exit(1);
                }
                Err(error) => {
                    eprintln!(
                        "historical status unknown: {}",
                        limit_or(&error, "existing trusted authority unavailable or invalid")
                    );
                    std::process::exit(1);
                }
            }
        }
        Command::Recover { run } => {
            let result = crate::config::ConfigDocument::load()
                .map_err(|_| crate::store::StoreError::Unsafe)
                .and_then(|document| crate::run_recovery::command_recover_document(&document, run));
            match result {
                Ok(state) => {
                    println!(
                        "{}",
                        serde_json::to_string(&state).expect("recovery serialization")
                    );
                    if matches!(state, crate::run_recovery::RecoveryState::Held { .. }) {
                        std::process::exit(1);
                    }
                }
                Err(error) => {
                    eprintln!(
                        "recovery held: {}; no launch, task completion or charge release",
                        limit_or(
                            &error,
                            "existing trusted authority, schema or runtime unavailable"
                        )
                    );
                    std::process::exit(1);
                }
            }
        }
        Command::Retire { command } => retire(&invocation, command),
        Command::Doctor {
            json,
            repositories,
            roots,
            store_dir,
            trusted_registry,
        } => {
            let result = (|| {
                let mut config = Config::load()?;
                if !repositories.is_empty() {
                    config.repositories = repositories;
                }
                if !roots.is_empty() {
                    config.roots = roots;
                }
                if store_dir.is_some() {
                    config.store_dir = store_dir;
                }
                if trusted_registry.is_some() {
                    config.trusted_registry = trusted_registry;
                }
                crate::doctor::report_with_git(&config, &invocation)
            })();
            match result {
                Ok(report) => {
                    // JSON is also the initial human-readable format; pretty by default.
                    let text = if json {
                        serde_json::to_string(&report)
                    } else {
                        serde_json::to_string_pretty(&report)
                    };
                    match text {
                        Ok(text) => println!("{text}"),
                        Err(_) => {
                            eprintln!("doctor report unavailable");
                            std::process::exit(1);
                        }
                    }
                }
                Err(_) => {
                    eprintln!(
                        "doctor requires valid explicit scope and configuration; see work doctor --help"
                    );
                    std::process::exit(1);
                }
            }
        }
    }
}

#[derive(Subcommand)]
enum RetireCommand {
    /// Persist a prepared retirement fence; production execution stays disabled
    Prepare {
        #[arg(long, value_parser = crate::inspection::parse_checkout)]
        operation: uuid::Uuid,
        #[arg(long, value_parser = crate::inspection::parse_checkout)]
        assertion: Option<uuid::Uuid>,
        #[arg(long)]
        task_complete: bool,
        #[arg(value_name = "checkout", value_parser = crate::inspection::parse_checkout)]
        checkout: uuid::Uuid,
    },
    /// Explicit validated abort; never auto-clears on expiry, reboot or flag removal
    Abort {
        #[arg(long, value_parser = crate::inspection::parse_checkout)]
        operation: uuid::Uuid,
        #[arg(long)]
        revision: u64,
        #[arg(value_name = "checkout", value_parser = crate::inspection::parse_checkout)]
        checkout: uuid::Uuid,
    },
    /// Read-only fence description; cannot mint capability
    Status {
        #[arg(value_name = "checkout", value_parser = crate::inspection::parse_checkout)]
        checkout: uuid::Uuid,
    },
}

fn retire(invocation: &crate::git::GitInvocation, command: RetireCommand) {
    let path = match crate::config::Config::discover_path() {
        Some(path) => path,
        None => {
            eprintln!("retire refused: configuration path unknown");
            std::process::exit(2);
        }
    };
    let report = match command {
        RetireCommand::Prepare {
            operation,
            assertion,
            task_complete,
            checkout,
        } => crate::inspection::prepare_retirement_with_git(
            invocation,
            &path,
            checkout,
            operation,
            assertion,
            task_complete,
        ),
        RetireCommand::Abort {
            operation,
            revision,
            checkout,
        } => crate::inspection::abort_retirement_with_git(
            invocation, &path, checkout, operation, revision,
        ),
        RetireCommand::Status { checkout } => crate::inspection::retirement_status(&path, checkout),
    };
    println!(
        "{}",
        serde_json::to_string(&report).expect("retirement serialization")
    );
    // Interpret the result under the actual requested command, not a heuristic
    // inferred from the report. In particular a fresh validated abort succeeds.
    let ok = match command {
        RetireCommand::Prepare { .. } => matches!(report.outcome(), "prepared" | "existing"),
        RetireCommand::Abort { .. } => matches!(report.outcome(), "aborted" | "existing"),
        RetireCommand::Status { .. } => report.outcome() == "observed",
    };
    if !ok {
        std::process::exit(1);
    }
}

/// A refusal for a limit of the store: its size, or the SQL budget.
fn says_limit(error: &crate::store::StoreError) -> bool {
    matches!(error, crate::store::StoreError::TooLarge(_)) || error.is_budget_stop()
}
/// The text of a refusal for a limit; `other` for each other error, because
/// these commands do not print its cause.
fn limit_or(error: &crate::store::StoreError, other: &str) -> String {
    if says_limit(error) {
        error.to_string()
    } else {
        other.into()
    }
}

fn next_step(error: &crate::store::StoreError) -> String {
    error
        .next_step()
        .map(|step| format!("; {step}"))
        .unwrap_or_default()
}

fn print_events(after: i64, limit: u64, json: bool) {
    let config = Config::load().unwrap_or_else(|err| {
        eprintln!("{err}");
        std::process::exit(1);
    });
    let page = if config.store_dir.is_some() {
        crate::interactive::events(&config, after, limit as usize)
    } else {
        Ok(crate::interactive::Events {
            schema_version: 1,
            events: vec![],
            last: after,
        })
    };
    match page {
        Ok(page) if json => println!(
            "{}",
            serde_json::to_string(&page).expect("events serialization")
        ),
        Ok(page) => {
            for event in &page.events {
                let text = |key: &str| event.get(key).and_then(|v| v.as_str()).unwrap_or("-");
                println!(
                    "{}  {}  {}  {}",
                    event["sequence"],
                    text("at"),
                    text("type"),
                    text("checkout")
                );
            }
            println!("last: {}", page.last);
        }
        Err(error) => {
            eprintln!(
                "events unavailable: {error}; nothing was changed{}",
                next_step(&error)
            );
            std::process::exit(1);
        }
    }
}

fn print_status(json: bool, live: bool) {
    // Read-only: a missing or present config never creates files.
    let config = Config::load().unwrap_or_else(|err| {
        eprintln!("{err}");
        std::process::exit(1);
    });
    let os = std::env::consts::OS;
    if config.store_dir.is_some() {
        match crate::interactive::status(&config, live) {
            Ok(report) => {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string(&report).expect("status serialization")
                    );
                    return;
                } else {
                    if !report.initialized {
                        println!("status: not initialized (configured authority absent)");
                    }
                    println!("charged: {}", report.charged);
                    for row in report.checkouts {
                        println!(
                            "{}  {}  owner={}  {}  {}\n  {}\n  next: {}",
                            row.checkout,
                            row.task,
                            row.owner,
                            row.state,
                            if row.task_finished {
                                "finished"
                            } else {
                                "unfinished"
                            },
                            row.path.display(),
                            row.next_action
                        );
                        if let Some(reason) = row.reason {
                            println!("  reason: {reason}");
                        }
                    }
                }
            }
            Err(error) => {
                eprintln!(
                    "status unavailable: {error}; existing authority was not initialized or repaired{}",
                    next_step(&error)
                );
                std::process::exit(1);
            }
        }
    } else {
        if json {
            println!(
                "{}",
                serde_json::to_string(&crate::interactive::Status::empty(&config))
                    .expect("status serialization")
            );
            return;
        }
        println!("status: not initialized (no store configured)");
    }
    println!("platform: {os}");
    println!("schema: {}", SchemaVersion::V1);
}
