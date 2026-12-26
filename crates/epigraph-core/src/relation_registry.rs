//! The relation registry: one source of truth, per edge relationship, for
//! what it connects, whether it moves belief, its PROV-O term and whether it
//! is a structural verb (backlog 0bd0d926).
//!
//! Migrations 416, 438 and 500 mirror [`REGISTRY`] in `public.relation_registry` for
//! future SQL readers (none reads it yet: 175 and 386 keep their own lists);
//! `epigraph-db/tests/relation_registry_416.rs` fails when the two differ,
//! and checks 386's belief movers against [`RelationSpec::moves_belief`] in
//! both directions.
//!
//! # What is registered
//!
//! Relations are registered progressively. Today:
//!
//! * the nine relations that move belief: the seven `link_epistemic` writes,
//!   plus `informs` and `frame_validates` (the other non-Neutral arms of
//!   `epigraph_engine::sheaf::restriction_kind_with_profile` and of 386's
//!   `epigraph_relationship_moves_belief`). Their endpoint types are NOT yet
//!   constrained
//!   ([`Endpoint::Any`]): evidence-to-claim `supports` and evidence-to-evidence
//!   `corroborates` are written alongside the claim-to-claim forms, and which
//!   shapes are live has not been measured;
//! * the structural verbs that need no new entity kind: `generated`, `used`,
//!   `based_on`, `associated_with`, `tests_hypothesis`. None moves belief or
//!   mints a factor;
//! * `CORROBORATED`, the act-only record of an agent re-asserting a claim
//!   (migration 438). Registration describes it; it admits no writer;
//! * `OPERATED_BY` and `MANUFACTURED_BY`, between two agents (migration 500).
//!   Two acts write `OPERATED_BY`: recording an operator link, and the MCP
//!   server's auth-lineage edge from its own agent to an authenticated caller.
//!
//! `refines` and `derived_from` are not registered.
//!
//! An unregistered relationship is unconstrained: [`admits`] returns `true`
//! and [`write_refusal`] returns `None` for it.
//!
//! # Enforcement
//!
//! * Writers: [`check_write`] refuses a wrong-typed edge for a relation
//!   with [`RelationSpec::enforced_on_write`] set, and names one of any other
//!   registered relation for the writer to report. Every edge INSERT of
//!   `epigraph-db`'s edge repository asks it (`epigraph_db`'s private
//!   `relation_types` module, which also lists the writers outside it), so
//!   the MCP tools, the ingests and the engine follow it; `POST
//!   /api/v1/edges` asks [`write_refusal`] first, to answer before it looks
//!   an endpoint up. Enforced today: every registered relation with typed ends
//!   but `generated`, which is report-only. The endpoint types of
//!   `CORROBORATED` are enforced by the database on every stamped session too
//!   (migration 438, `COR02`).
//!   `None` from [`write_refusal`] is not permission to write: an act-only
//!   name is refused by `is_act_only_corroborated` first.
//! * Readers: only the PROV-O export (`epigraph_engine::export::prov`) drops
//!   an edge [`admits`] refuses today, whether or not writes are enforced, so
//!   a wrong-typed row already stored is not exported as the relation it
//!   names. The other readers (reasoning, lineage, neighborhood) do not
//!   consult the registry yet.
//!
//! # PROV-O direction
//!
//! [`RelationSpec::prov_term`] names the predicate only. Its subject is the
//! edge's SOURCE for `used` (activity used entity), `based_on` (entity was
//! derived from entity) and `associated_with` (activity was associated with
//! agent), and the edge's TARGET for `generated` (written generator ->
//! generated, so the generated entity is the target).

use crate::edge::relationships::canonical_relationship;

/// The entity types an end of a relation may have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endpoint {
    /// Not yet constrained: any registered entity type.
    Any,
    /// One of these `entity_types.type_name` values.
    OneOf(&'static [&'static str]),
}

impl Endpoint {
    /// Whether an end of this kind may have `entity_type`.
    #[must_use]
    pub fn admits(&self, entity_type: &str) -> bool {
        match self {
            Self::Any => true,
            Self::OneOf(types) => types.contains(&entity_type),
        }
    }

    /// The allowed types, or `None` for [`Endpoint::Any`] (the SQL mirror's
    /// NULL).
    #[must_use]
    pub fn types(&self) -> Option<&'static [&'static str]> {
        match self {
            Self::Any => None,
            Self::OneOf(types) => Some(types),
        }
    }
}

/// One registered relation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelationSpec {
    /// The canonical `edges.relationship` spelling.
    pub name: &'static str,
    /// The types the edge's source may have.
    pub domain: Endpoint,
    /// The types the edge's target may have.
    pub range: Endpoint,
    /// Whether an edge of this relation transmits belief to its target.
    pub moves_belief: bool,
    /// The PROV-O predicate the export maps it to, if any.
    pub prov_term: Option<&'static str>,
    /// A structural verb: records an act or a structural fact, never a stance
    /// on a claim's truth. A verb never moves belief.
    pub verb_event: bool,
    /// Whether writers refuse an edge whose endpoint types this spec does not
    /// admit.
    pub enforced_on_write: bool,
}

const EPISTEMIC: RelationSpec = RelationSpec {
    name: "",
    domain: Endpoint::Any,
    range: Endpoint::Any,
    moves_belief: true,
    prov_term: None,
    verb_event: false,
    enforced_on_write: false,
};

/// A structural verb from one agent to another, with no PROV-O term.
const BETWEEN_AGENTS: RelationSpec = RelationSpec {
    name: "",
    domain: Endpoint::OneOf(&["agent"]),
    range: Endpoint::OneOf(&["agent"]),
    moves_belief: false,
    prov_term: None,
    verb_event: true,
    enforced_on_write: true,
};

/// Every registered relation, sorted by name.
pub const REGISTRY: &[RelationSpec] = &[
    // Agent -> a claim it re-asserted without writing it. Being registered
    // makes it writable by nobody: only the re-assertion acts write it, every
    // generic writer refuses the name (`COR01`) before it reads this entry,
    // and migration 438 binds the source to the session's principal.
    RelationSpec {
        name: crate::edge::relationships::CORROBORATED,
        domain: Endpoint::OneOf(&["agent"]),
        range: Endpoint::OneOf(&["claim"]),
        moves_belief: false,
        prov_term: None,
        verb_event: true,
        enforced_on_write: true,
    },
    // Instrument agent -> the organization agent that made it.
    RelationSpec {
        name: crate::edge::relationships::MANUFACTURED_BY,
        ..BETWEEN_AGENTS
    },
    // Software agent or instrument -> the person who operates it. Written
    // when an operator link is recorded and as the MCP server's auth-lineage
    // edge (`record_auth_lineage`); the edge routes refuse the name.
    RelationSpec {
        name: crate::edge::relationships::OPERATED_BY,
        ..BETWEEN_AGENTS
    },
    // Activity -> the agent it was carried out by or for. Written by the
    // literature ingest and the claim ingest as activity -> agent.
    RelationSpec {
        name: "associated_with",
        domain: Endpoint::OneOf(&["activity", "experiment"]),
        range: Endpoint::OneOf(&["agent"]),
        moves_belief: false,
        prov_term: Some("prov:wasAssociatedWith"),
        verb_event: true,
        enforced_on_write: true,
    },
    // Artifact -> the artifact it was derived from (role: derivation). The
    // observation -> artifact form waits for the observation kind.
    RelationSpec {
        name: "based_on",
        domain: Endpoint::OneOf(&["source_artifact"]),
        range: Endpoint::OneOf(&["source_artifact"]),
        moves_belief: false,
        prov_term: Some("prov:wasDerivedFrom"),
        verb_event: true,
        enforced_on_write: true,
    },
    RelationSpec {
        name: "contradicts",
        ..EPISTEMIC
    },
    RelationSpec {
        name: "corroborates",
        ..EPISTEMIC
    },
    RelationSpec {
        name: "elaborates",
        ..EPISTEMIC
    },
    // Frame evidence: moves belief through the sheaf's frame-evidence arm.
    RelationSpec {
        name: "frame_validates",
        ..EPISTEMIC
    },
    RelationSpec {
        name: "generalizes",
        ..EPISTEMIC
    },
    // Generator -> what it generated. Written activity -> claim (the git and
    // literature ingests), span -> claim (stored edges only; the span
    // routes are deleted) and agent ->
    // claim (the claim ingest's authorship). `claim` stays in the domain
    // because the lineage walk and the PROV-O export read a claim -> claim
    // `generated` edge as derivation; narrowing it waits for a measurement.
    RelationSpec {
        name: "generated",
        domain: Endpoint::OneOf(&["activity", "agent", "claim", "experiment", "span"]),
        range: Endpoint::Any,
        moves_belief: false,
        prov_term: Some("prov:wasGeneratedBy"),
        verb_event: true,
        enforced_on_write: false,
    },
    RelationSpec {
        name: "informs",
        ..EPISTEMIC
    },
    RelationSpec {
        name: "refutes",
        ..EPISTEMIC
    },
    RelationSpec {
        name: "specializes",
        ..EPISTEMIC
    },
    RelationSpec {
        name: "supports",
        ..EPISTEMIC
    },
    // Experiment (a run) -> the hypothesis claim it tests.
    RelationSpec {
        name: "tests_hypothesis",
        domain: Endpoint::OneOf(&["experiment"]),
        range: Endpoint::OneOf(&["claim"]),
        moves_belief: false,
        prov_term: None,
        verb_event: true,
        enforced_on_write: true,
    },
    // Activity or run -> an artifact it used, or the instrument agent it ran
    // on.
    RelationSpec {
        name: "used",
        domain: Endpoint::OneOf(&["activity", "experiment"]),
        range: Endpoint::OneOf(&["agent", "source_artifact"]),
        moves_belief: false,
        prov_term: Some("prov:used"),
        verb_event: true,
        enforced_on_write: true,
    },
];

/// The registered spec for `relationship`, in any spelling the writers
/// canonicalize to it (`SUPPORTS` is `supports`; `REFINES` is not `refines`).
#[must_use]
pub fn lookup(relationship: &str) -> Option<&'static RelationSpec> {
    let canonical = canonical_relationship(relationship);
    REGISTRY.iter().find(|s| s.name == canonical)
}

/// Whether an edge `source_type -[relationship]-> target_type` is the relation
/// it names. `true` for an unregistered relationship.
#[must_use]
pub fn admits(relationship: &str, source_type: &str, target_type: &str) -> bool {
    lookup(relationship).is_none_or(|s| s.domain.admits(source_type) && s.range.admits(target_type))
}

/// What a writer does with an edge, by [`check_write`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteCheck {
    /// The registry admits the edge, or does not register its relationship.
    Admitted,
    /// Outside the registry, for a relation not enforced on write yet: write
    /// the edge and report the reason.
    Reported(String),
    /// Outside the registry, for a relation with
    /// [`RelationSpec::enforced_on_write`]: write nothing.
    Refused(String),
}

/// Whether a writer writes, writes and reports, or refuses the edge
/// `source_type -[relationship]-> target_type`.
#[must_use]
pub fn check_write(relationship: &str, source_type: &str, target_type: &str) -> WriteCheck {
    let Some(spec) = lookup(relationship) else {
        return WriteCheck::Admitted;
    };
    let end = |kind: &str, end: Endpoint, got: &str| {
        (!end.admits(got)).then(|| {
            format!(
                "'{}' takes a {kind} of type {}, not '{got}'",
                spec.name,
                end.types().unwrap_or(&[]).join(" or ")
            )
        })
    };
    match end("source", spec.domain, source_type).or_else(|| end("target", spec.range, target_type))
    {
        None => WriteCheck::Admitted,
        Some(reason) if spec.enforced_on_write => WriteCheck::Refused(reason),
        Some(reason) => WriteCheck::Reported(reason),
    }
}

/// Why a writer must refuse the edge `source_type -[relationship]-> target_type`,
/// or `None` to accept it. Only a relation with
/// [`RelationSpec::enforced_on_write`] is ever refused.
#[must_use]
pub fn write_refusal(relationship: &str, source_type: &str, target_type: &str) -> Option<String> {
    match check_write(relationship, source_type, target_type) {
        WriteCheck::Refused(reason) => Some(reason),
        WriteCheck::Admitted | WriteCheck::Reported(_) => None,
    }
}

/// The relations that move belief.
pub fn belief_moving() -> impl Iterator<Item = &'static str> {
    REGISTRY.iter().filter(|s| s.moves_belief).map(|s| s.name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_registry_is_sorted_and_unique() {
        for pair in REGISTRY.windows(2) {
            assert!(
                pair[0].name < pair[1].name,
                "{} / {}",
                pair[0].name,
                pair[1].name
            );
        }
    }

    #[test]
    fn names_are_canonical_spellings() {
        for s in REGISTRY {
            assert_eq!(canonical_relationship(s.name), s.name);
        }
    }

    #[test]
    fn no_verb_moves_belief() {
        for s in REGISTRY.iter().filter(|s| s.verb_event) {
            assert!(!s.moves_belief, "{} is a verb and moves belief", s.name);
        }
    }

    #[test]
    fn the_belief_movers_are_the_sheafs_non_neutral_relations() {
        let mut movers: Vec<_> = belief_moving().collect();
        movers.sort_unstable();
        assert_eq!(
            movers,
            [
                "contradicts",
                "corroborates",
                "elaborates",
                "frame_validates",
                "generalizes",
                "informs",
                "refutes",
                "specializes",
                "supports"
            ]
        );
    }

    #[test]
    fn the_new_verbs_carry_their_prov_terms() {
        let prov = |r| lookup(r).and_then(|s| s.prov_term);
        assert_eq!(prov("generated"), Some("prov:wasGeneratedBy"));
        assert_eq!(prov("used"), Some("prov:used"));
        assert_eq!(prov("based_on"), Some("prov:wasDerivedFrom"));
        assert_eq!(prov("associated_with"), Some("prov:wasAssociatedWith"));
        assert_eq!(prov("tests_hypothesis"), None);
    }

    #[test]
    fn lookup_folds_only_the_case_folded_relations() {
        assert_eq!(lookup("SUPPORTS").map(|s| s.name), Some("supports"));
        assert!(lookup("USED").is_none());
        assert!(lookup("refines").is_none());
    }

    #[test]
    fn used_runs_from_an_activity_or_run_to_an_artifact_or_instrument() {
        assert!(write_refusal("used", "experiment", "source_artifact").is_none());
        assert!(write_refusal("used", "activity", "agent").is_none());
        let wrong = write_refusal("used", "claim", "claim").expect("claim -> claim refused");
        assert!(
            wrong.contains("source") && wrong.contains("'claim'"),
            "{wrong}"
        );
        let wrong = write_refusal("used", "experiment", "claim").expect("-> claim refused");
        assert!(wrong.contains("target"), "{wrong}");
    }

    #[test]
    fn based_on_runs_between_artifacts() {
        assert!(write_refusal("based_on", "source_artifact", "source_artifact").is_none());
        assert!(write_refusal("based_on", "claim", "source_artifact").is_some());
        assert!(write_refusal("based_on", "source_artifact", "claim").is_some());
    }

    #[test]
    fn a_wrong_typed_edge_is_refused_or_reported_by_the_specs_flag() {
        for (rel, source, target) in [
            ("used", "claim", "claim"),
            ("based_on", "source_artifact", "claim"),
            ("tests_hypothesis", "claim", "claim"),
            ("associated_with", "claim", "agent"),
            ("OPERATED_BY", "agent", "claim"),
            ("MANUFACTURED_BY", "claim", "agent"),
        ] {
            assert!(matches!(
                check_write(rel, source, target),
                WriteCheck::Refused(_)
            ));
        }
        let WriteCheck::Reported(reason) = check_write("generated", "evidence", "claim") else {
            panic!("an unenforced relation is reported, not refused or passed over");
        };
        assert!(reason.contains("source of type activity"), "{reason}");
        for (rel, source, target) in [
            ("tests_hypothesis", "experiment", "claim"),
            ("associated_with", "activity", "agent"),
            ("OPERATED_BY", "agent", "agent"),
            ("MANUFACTURED_BY", "agent", "agent"),
            ("used", "activity", "agent"),
            ("supports", "agent", "claim"),
            ("refines", "claim", "evidence"),
        ] {
            assert_eq!(check_write(rel, source, target), WriteCheck::Admitted);
        }
    }

    #[test]
    fn generated_is_read_typed_but_not_write_refused() {
        assert!(!admits("generated", "evidence", "claim"));
        assert!(write_refusal("generated", "evidence", "claim").is_none());
        assert!(admits("generated", "span", "claim"));
    }

    /// The registry types `CORROBORATED`; it does not open it. Only the exact
    /// spelling is the registered relation, and the reservation still covers
    /// every spelling.
    #[test]
    fn corroborated_is_a_typed_neutral_verb_that_stays_act_only() {
        use crate::edge::relationships::{is_act_only_corroborated, CORROBORATED};
        let spec = lookup(CORROBORATED).expect("registered");
        assert!(spec.verb_event && !spec.moves_belief && spec.enforced_on_write);
        assert!(write_refusal(CORROBORATED, "agent", "claim").is_none());
        assert!(write_refusal(CORROBORATED, "claim", "claim").is_some());
        assert!(write_refusal(CORROBORATED, "agent", "agent").is_some());
        assert!(lookup("corroborated").is_none());
        assert_eq!(lookup("corroborates").map(|s| s.moves_belief), Some(true));
        for r in ["CORROBORATED", "Corroborated", "corroborated"] {
            assert!(is_act_only_corroborated(r), "{r}");
        }
    }

    #[test]
    fn an_unregistered_or_epistemic_relation_is_unconstrained() {
        assert!(admits("refines", "claim", "evidence"));
        assert!(write_refusal("refines", "claim", "evidence").is_none());
        assert!(admits("supports", "evidence", "claim"));
    }
}
