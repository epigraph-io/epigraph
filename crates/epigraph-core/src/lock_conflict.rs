//! The answer to a write that lost a lock conflict: its words, and the marks
//! a client recognises it by.
//!
//! `PostgreSQL` ends one of two transactions that wait for each other, or a
//! wait that passed the session's `lock_timeout`. When the write it ended was
//! one transaction, nothing of it was kept and the same call can be sent
//! again. The caller reads that in one of the sentences here. A client
//! must not have to read English, and must not take another conflict for this
//! one, so the machine-readable half of the answer carries
//! `"code": "lock_conflict"` and `"retryable": true` with any of them
//! ([`mark`]): `details` in the REST answer, `data` in the MCP one.
//!
//! A share answers for itself when a claim that joined it late is busy
//! ([`SHARE_LATE_CLAIM_RETRY`]): it does not wait for that one.
//!
//! Every sentence promises that nothing was changed. A path that may have
//! committed part of its work uses none, and so never carries the code.

use serde_json::{Map, Value};

/// The `code` of the answer. Part of the REST and MCP contract: clients
/// compare it, so it never changes.
pub const LOCK_CONFLICT_CODE: &str = "lock_conflict";

/// What a caller is told of a deadlock by the acts that settle a dispute.
pub const DEADLOCK_RETRY: &str = "another change to the same claims was in progress and this one \
                                  gave way; nothing was written; retry";

/// What a caller is told when the database stopped its write to resolve a
/// lock conflict and the whole write was rolled back.
pub const LOCK_CONFLICT_RETRY: &str =
    "another change to the same claims was running at the same time, so the database stopped this \
     one; nothing was changed: retry the call";

/// What a caller is told whose ingest has many new claims, when others like it
/// left too little room in the database's lock table for as long as it waited.
pub const BULK_CLAIMS_RETRY: &str =
    "other large ingests are running and the database takes only so many new claims at a time; \
     nothing was changed: retry the call when they are done";

/// What migration 479's `epigraph_lock_claims_for_share` raises (`40001`) when
/// another change holds a claim that was joined to a share after the share
/// took its locks. The words are the migration's, and must equal them. The
/// other `VIS04` refusals are not here: there a claim's owner or audience did
/// change, and the act has to be looked at again.
pub const SHARE_LATE_CLAIM_RETRY: &str =
    "VIS04: a claim next to these changed while share_claims_with_team ran; nothing was changed, \
     retry";

/// What migration 545's `epigraph_lock_claims_for_audience_change` raises
/// (`40001`) when an act that publishes, shares or takes back claims did not get
/// their locks in the time it waits for links and other writes to them. The words
/// are the migration's, and must equal them.
pub const AUDIENCE_CHANGE_BUSY_RETRY: &str =
    "VIS04: other writes are using these claims or links to them; nothing was changed, retry";

/// Whether `message` is one of the sentences of a lost lock conflict, whole:
/// a longer text that quotes one is another answer.
#[must_use]
pub fn is_answer(message: &str) -> bool {
    [
        LOCK_CONFLICT_RETRY,
        DEADLOCK_RETRY,
        BULK_CLAIMS_RETRY,
        SHARE_LATE_CLAIM_RETRY,
        AUDIENCE_CHANGE_BUSY_RETRY,
    ]
    .contains(&message)
}

/// Adds `code` ([`LOCK_CONFLICT_CODE`]) and `retryable: true` to `details`
/// when `message` is a lost lock conflict's ([`is_answer`]); leaves the
/// details of any other answer as they are.
pub fn mark(message: &str, details: &mut Map<String, Value>) {
    if is_answer(message) {
        details.insert("code".into(), LOCK_CONFLICT_CODE.into());
        details.insert("retryable".into(), true.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_lost_lock_conflict_is_marked() {
        for message in [
            LOCK_CONFLICT_RETRY,
            DEADLOCK_RETRY,
            BULK_CLAIMS_RETRY,
            SHARE_LATE_CLAIM_RETRY,
            AUDIENCE_CHANGE_BUSY_RETRY,
        ] {
            let mut details = Map::new();
            details.insert("code".into(), Value::Null);
            mark(message, &mut details);
            assert_eq!(
                Value::Object(details),
                serde_json::json!({ "code": "lock_conflict", "retryable": true })
            );
        }
        for message in [
            "the claim is not current".to_string(),
            "retry".to_string(),
            "VIS04: 1 of 2 claim(s) changed owner or visibility while share_claims_with_team ran; \
             nothing was changed, retry"
                .to_string(),
            format!("step 2: {LOCK_CONFLICT_RETRY}"),
        ] {
            let mut details = Map::new();
            mark(&message, &mut details);
            assert!(details.is_empty(), "{message}");
        }
    }
}
