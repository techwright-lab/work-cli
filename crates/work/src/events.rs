use serde::{Deserialize, Serialize};
use uuid::Uuid;
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    InteractiveRemoval {
        checkout: Uuid,
        operation: Uuid,
        phase: String,
        record: String,
    },
    AttributionGapRecorded {
        checkout: Uuid,
        group: Uuid,
        run: Uuid,
        event_id: Uuid,
    },
    CaptureFinalizationChanged {
        checkout: Uuid,
        run: Uuid,
        operation: Uuid,
        revision: u64,
        change: crate::capture_finalization::Change,
    },
    TaskFinished {
        checkout: Uuid,
        operation: Uuid,
    },
    FinishCaptureResult {
        checkout: Uuid,
        operation: Uuid,
    },
    AdoptedJournalChanged {
        checkout: Uuid,
        group: Uuid,
        run: Uuid,
        revision: u64,
    },
    RunJournalChanged {
        checkout: Uuid,
        group: Uuid,
        run: Uuid,
        revision: u64,
        change: crate::run_journal::JournalChange,
    },
    AllocationStage {
        checkout: Uuid,
        operation: Uuid,
        stage: String,
        reason: Option<String>,
    },
    /// Observed ancestry, not evidence of process authorship.
    HeadAdvanced {
        checkout: Uuid,
        old: String,
        new: String,
    },
    Reserved {
        checkout: Uuid,
        low_disk: bool,
    },
    WriterAcquired {
        checkout: Uuid,
        group: Uuid,
    },
    OwnerTransferred {
        checkout: Uuid,
        from: String,
        to: String,
    },
    OwnerEscalated {
        checkout: Uuid,
        from: String,
        to: String,
        over_quota: bool,
    },
    QuarantineActionChanged {
        checkout: Uuid,
        operation: Uuid,
        revision: u64,
        state: String,
        reason: Option<String>,
    },
    RetirementIntentChanged {
        checkout: Uuid,
        operation: Uuid,
        revision: u64,
        stage: String,
        reason: Option<String>,
    },
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingEvent {
    pub sequence: i64,
    pub event: Event,
}

/// The outbox payload of an event: its JSON, with the time `at` when the store
/// records it, in RFC 3339 UTC with milliseconds. The bytes before `at` are the
/// JSON that earlier versions wrote. Readers ignore `at`; an event that an older
/// Work wrote has none.
pub(crate) fn payload(event: &Event) -> serde_json::Result<String> {
    let mut text = serde_json::to_string(event)?;
    // An internally tagged enum always serializes as a non-empty object.
    debug_assert!(text.starts_with("{\"type\":") && text.ends_with('}'));
    text.pop();
    text.push_str(",\"at\":\"");
    text.push_str(&now());
    text.push_str("\"}");
    Ok(text)
}

pub(crate) fn now() -> String {
    chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now())
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// The payload without the `at` that `payload` adds, for tests that compare
/// exact bytes.
#[cfg(test)]
pub(crate) fn untimed(payload: &str) -> String {
    const SUFFIX: usize = ",\"at\":\"".len() + "2026-11-29T05:21:25.123Z".len() + "\"}".len();
    match payload.len().checked_sub(SUFFIX) {
        Some(i) if payload[i..].starts_with(",\"at\":\"") && payload.ends_with("Z\"}") => {
            format!("{}}}", &payload[..i])
        }
        _ => payload.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_time_follows_the_bytes_that_older_versions_wrote() {
        let event = super::Event::TaskFinished {
            checkout: uuid::Uuid::nil(),
            operation: uuid::Uuid::nil(),
        };
        let old = serde_json::to_string(&event).unwrap();
        let new = super::payload(&event).unwrap();
        assert!(new.starts_with(&old[..old.len() - 1]), "{new}");
        assert_eq!(super::untimed(&new), old);
        let parsed: super::Event = serde_json::from_str(&new).unwrap();
        assert_eq!(parsed, event);
        let value: serde_json::Value = serde_json::from_str(&new).unwrap();
        let at = value["at"].as_str().unwrap();
        assert!(chrono::DateTime::parse_from_rfc3339(at).is_ok(), "{at}");
    }
}
