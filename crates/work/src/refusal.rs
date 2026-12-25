//! The JSON that `start`, `finish` and `remove` print on stdout when they
//! refuse, beside the text on stderr. The exit code stays 1.
use serde::Serialize;

#[derive(Debug, Serialize)]
pub(crate) struct Refusal {
    pub command: &'static str,
    /// Always `refused`: the command changed nothing that the caller must undo.
    pub outcome: &'static str,
    pub reason_code: &'static str,
    /// The same text as on stderr.
    pub reason: String,
    /// True when the same command can succeed later with no other change.
    pub retry: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation: Option<uuid::Uuid>,
    /// The charged checkouts, when capacity refuses a start.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub checkouts: Vec<Charged>,
}

#[derive(Debug, Serialize)]
pub(crate) struct Charged {
    pub checkout: uuid::Uuid,
    pub task: String,
    pub path: std::path::PathBuf,
    pub next_action: &'static str,
}

/// The reason codes, with the texts that give them. The first match wins.
const CODES: &[(&str, &[&str])] = &[
    // First: the refusal names what failed, and that text can hold another
    // code's words.
    ("not_checkout", &["is not the checkout of this store"]),
    ("locked", &["locked by another work command"]),
    ("in_flight", &["checkout operations in flight"]),
    // Before `store_too_large`: its text holds both.
    ("store_in_use", &["while another process uses the store"]),
    ("store_too_large", &["store too large"]),
    ("not_found", &["no single checkout matches"]),
    ("unfinished", &["task not finished"]),
    ("capacity", &["capacity unavailable"]),
    (
        "dirty",
        &[
            "dirty, untracked or ignored content",
            "has modified or untracked files",
        ],
    ),
    (
        "private_git",
        &[
            "unpreserved private commit message",
            "unsupported private Git artifact",
            "unsupported private reflog",
            "names no commit",
            "are on no branch",
        ],
    ),
    ("inspection_incomplete", &["inspection incomplete"]),
    (
        "outcome_unknown",
        &["outcome unknown", "correct it by hand"],
    ),
    (
        "collision",
        &[
            "destination folder is not empty",
            "collision",
            "inside another checkout or repository",
            "at another destination",
        ],
    ),
    (
        "invalid_request",
        &[
            "--destination must",
            "--ref must",
            "has other --ref values",
            "unsafe branch/base ref",
            "unsafe actor/owner/task",
            "supply --actor",
            "configure and supply",
            "operation must be UUIDv7",
            "not allowed by configuration",
            "existing branch requires explicit --reuse-branch",
            "with the same options",
        ],
    ),
    ("repository", &["repository not added"]),
    ("config", &["config error", "invalid configuration"]),
    ("outcome_conflict", &["finished earlier with outcome"]),
    ("changed", &["changed"]),
];
const RETRY: &[&str] = &["locked", "in_flight", "store_in_use", "changed"];

/// The reason code of a refusal text, and whether a retry can succeed.
pub(crate) fn classify(reason: &str) -> (&'static str, bool) {
    let code = CODES
        .iter()
        .find(|(_, texts)| texts.iter().any(|text| reason.contains(text)))
        .map_or("held", |(code, _)| *code);
    (code, RETRY.contains(&code))
}

impl Refusal {
    pub(crate) fn new(command: &'static str, reason: String) -> Self {
        let (reason_code, retry) = classify(&reason);
        Self {
            command,
            outcome: "refused",
            reason_code,
            reason,
            retry,
            operation: None,
            checkouts: Vec::new(),
        }
    }
    /// Print the text on stderr and the JSON on stdout, then exit 1.
    pub(crate) fn exit(self) -> ! {
        eprintln!("{}", self.reason);
        println!(
            "{}",
            serde_json::to_string(&self).expect("refusal serialization")
        );
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::classify;

    #[test]
    fn each_known_text_has_its_code_and_other_text_is_held() {
        for (text, code, retry) in [
            (
                "start refused: locked by another work command (waited 60 s)",
                "locked",
                true,
            ),
            (
                "finish refused: checkout operations in flight",
                "in_flight",
                true,
            ),
            (
                "remove held: no single checkout matches x; see work status",
                "not_found",
                false,
            ),
            (
                "remove held: task not finished; record its end",
                "unfinished",
                false,
            ),
            (
                "start refused: capacity unavailable; inspect",
                "capacity",
                false,
            ),
            (
                "remove held: checkout has modified or untracked files: a",
                "dirty",
                false,
            ),
            (
                "remove held: unsupported private reflog",
                "private_git",
                false,
            ),
            (
                "remove held: initial collection: inspection incomplete: [Hardlink]",
                "inspection_incomplete",
                false,
            ),
            (
                "remove held: previous removal outcome unknown",
                "outcome_unknown",
                false,
            ),
            (
                "start refused: destination folder is not empty",
                "collision",
                false,
            ),
            (
                "start refused: unsafe branch/base ref",
                "invalid_request",
                false,
            ),
            (
                "start refused: repository not added: unsafe Git metadata",
                "repository",
                false,
            ),
            (
                "config error: configuration file does not exist: /x",
                "config",
                false,
            ),
            (
                "finish refused: the task was finished earlier with outcome failed",
                "outcome_conflict",
                false,
            ),
            (
                "the folder /w/x is not the checkout of this store (Git backlink mismatch); \
                 work deletes nothing in it; capacity held",
                "not_checkout",
                false,
            ),
            (
                "the folder /w/x is not the checkout of this store (Git binding changed \
                 before identity dispatch); work deletes nothing in it; capacity held",
                "not_checkout",
                false,
            ),
            (
                "the folder /w/x is not the checkout of this store (its parent is not the \
                 folder of the removal record); work deletes nothing in it",
                "not_checkout",
                false,
            ),
            (
                "the folder /w/x is not the checkout of this store (it holds /w/x/m, a folder \
                 on another device or a mount point); work deletes nothing in it; capacity held",
                "not_checkout",
                false,
            ),
            (
                "finish refused: store too large: x; x-wal cannot move into x while another \
                 process uses the store: run the command again",
                "store_in_use",
                true,
            ),
            (
                "finish refused: store too large: x; no work command makes it smaller",
                "store_too_large",
                false,
            ),
            ("remove held: lifecycle context changed", "changed", true),
            ("remove held: something new", "held", false),
        ] {
            assert_eq!(classify(text), (code, retry), "{text}");
        }
    }
}
