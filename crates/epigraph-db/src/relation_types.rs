//! The relation registry, asked by every Rust statement that INSERTs an edge
//! through this crate (backlog 0bd0d926).
//!
//! [`check`] runs right before each edge INSERT of `repos/edge.rs` (`create`,
//! the create-if-absent probe, the four symmetric forms) and in
//! `repos/edge_signature.rs::insert_attested_conn`, the signed form of all of
//! them. So the MCP tools, the ingests and the engine follow the same endpoint
//! rule `POST /api/v1/edges` does:
//!
//! * a relation enforced on write refuses a wrong-typed edge
//!   (`DbError::InvalidData`: 400 over HTTP) and nothing is written;
//! * a registered relation that is not enforced yet is REPORT-ONLY: the write
//!   goes on and one warning names the relation and the two types, never an
//!   id. It can fire for `generated` only: the epistemic relations are
//!   registered with unconstrained ends;
//! * an unregistered relation is unconstrained.
//!
//! It judges the edge submitted, not the row written. The create-if-absent
//! probe answers with an existing row before it asks; the symmetric forms ask
//! first, so they refuse a wrong-typed edge even where such a row is in force,
//! and may report one that their guard then finds already stored.
//!
//! Outside it, each writing a fixed or allow-listed set that holds no enforced
//! relation: the `INSERT` of `dekg migrate` (`PERSPECTIVE_OF`, `MEMBER_OF`,
//! `CONTRIBUTES_TO`), of the bridge reranker (its `VALID_RELATIONSHIPS`), of
//! the legacy dedup identity backfill (the duplicate-identity link), and the
//! database functions `edge_writer_signing_ratchet.rs` registers (the plan
//! membership definer writes only `executes`). The operator-link functions
//! write one enforced relation, `OPERATED_BY`, always between two agents.
//! `CORROBORATED` has a database
//! guard as well (migration 438).

use crate::errors::DbError;
use epigraph_core::relation_registry::{check_write, WriteCheck};

/// Refuse, report or pass the edge `source_type -[relationship]-> target_type`
/// (see the module docs).
pub(crate) fn check(
    relationship: &str,
    source_type: &str,
    target_type: &str,
) -> Result<(), DbError> {
    match check_write(relationship, source_type, target_type) {
        WriteCheck::Admitted => Ok(()),
        WriteCheck::Reported(reason) => {
            tracing::warn!(
                target: "relation_registry",
                relationship,
                source_type,
                target_type,
                reason = %reason,
                "an edge outside the relation registry was submitted (report-only)"
            );
            Ok(())
        }
        WriteCheck::Refused(reason) => Err(DbError::InvalidData { reason }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tracing::field::{Field, Visit};
    use tracing::span;

    /// Keeps the fields of every event under this module's target.
    struct Capture(Arc<Mutex<Vec<String>>>);

    struct Fields(String);
    impl Visit for Fields {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            self.0.push_str(&format!("{}={value:?};", field.name()));
        }
    }

    impl tracing::Subscriber for Capture {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
            span::Id::from_u64(1)
        }
        fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
        fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            if event.metadata().target() == "relation_registry" {
                let mut f = Fields(String::new());
                event.record(&mut f);
                self.0.lock().unwrap().push(f.0);
            }
        }
        fn enter(&self, _: &span::Id) {}
        fn exit(&self, _: &span::Id) {}
    }

    /// An unenforced relation outside its registered types passes and is
    /// reported once; an admitted, an unregistered and a refused edge report
    /// nothing.
    #[test]
    fn only_an_unenforced_relation_outside_the_registry_is_reported() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        tracing::subscriber::with_default(Capture(Arc::clone(&seen)), || {
            check("generated", "evidence", "claim").expect("report-only: written");
            check("generated", "activity", "claim").expect("admitted");
            check("refines", "claim", "evidence").expect("unregistered");
            check("used", "claim", "claim").expect_err("enforced: refused");
        });
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert!(
            seen[0].contains("relationship=\"generated\"")
                && seen[0].contains("source_type=\"evidence\""),
            "{seen:?}"
        );
    }
}
