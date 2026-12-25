//! The answer to a write that lost a lock conflict: its words, and the marks
//! a client recognises it by.
//!
//! `PostgreSQL` ends one of two transactions that wait for each other, or a
//! wait that passed the session's `lock_timeout`. When the write it ended was
//! one transaction, nothing of it was kept and the same call can be sent
//! again. The caller reads that in one of the two sentences here. A client
//! must not have to read English, and must not take another conflict for this
//! one, so the machine-readable half of the answer carries
//! `"code": "lock_conflict"` and `"retryable": true` with either sentence
//! ([`mark`]): `details` in the REST answer, `data` in the MCP one.
//!
//! Both sentences promise that nothing was changed. A path that may have
//! committed part of its work uses neither, and so never carries the code.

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

/// Whether `message` is one of the two sentences of a lost lock conflict,
/// whole: a longer text that quotes one is another answer.
#[must_use]
pub fn is_answer(message: &str) -> bool {
    message == LOCK_CONFLICT_RETRY || message == DEADLOCK_RETRY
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
        for message in [LOCK_CONFLICT_RETRY, DEADLOCK_RETRY] {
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
            format!("step 2: {LOCK_CONFLICT_RETRY}"),
        ] {
            let mut details = Map::new();
            mark(&message, &mut details);
            assert!(details.is_empty(), "{message}");
        }
    }
}
