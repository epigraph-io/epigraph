//! PROV-O export mapping: internal edge relationship names to
//! `http://www.w3.org/ns/prov#` predicates, applied **only** at
//! serialization time. Nothing here writes to the database.
//!
//! # Why PROV-O over RO-Crate
//!
//! This graph's provenance shape is claims (PROV Entities), the edges
//! between them (PROV relations), the agents that authored them (PROV
//! Agents), and reasoning traces (PROV Activities) — there are no packaged
//! research-object *files* to describe, which is RO-Crate's core use case
//! (an `ro-crate-metadata.json` manifest for a directory of research
//! artifacts). PROV-O also already has a foothold here:
//! `crates/epigraph-mcp/src/tools/provenance.rs::get_provenance` already
//! emits a partial `prov:` JSON-LD bundle, and `edges.relationship` already
//! carries PROV-flavored names (`attributed_to`, `associated_with`) with
//! comments citing `prov:wasAttributedTo` / `prov:wasAssociatedWith`
//! directly. Extending that vocabulary end-to-end is the smaller, more
//! natural change.
//!
//! # Export-time-only
//!
//! `edges.relationship` stores internal names (`derived_from`,
//! `supersedes`, ...) and an edges-API allow-list
//! (`crates/epigraph-api/src/routes/edges.rs::VALID_RELATIONSHIPS`) rejects
//! unknown relationship types — renaming the column to PROV-O predicates
//! live is not possible without breaking every write path, and this repo's
//! `CLAUDE.md` reserves `supersedes` specifically for epistemic-replacement
//! semantics. So the mapping in this module is applied only when building
//! the exported JSON-LD document; the underlying row is never touched.
//!
//! # Scope: no `prov:Activity` nodes (yet)
//!
//! `get_provenance` (the existing MCP tool) maps `reasoning_traces` rows to
//! `prov:Activity`. This module deliberately does not: it emits the
//! activity-less shorthand form of derivation (`entity1 prov:wasDerivedFrom
//! entity2`, which PROV-O explicitly permits as short for "some activity
//! generated entity1 by using entity2") rather than reconstructing full
//! Entity-Activity-Agent triples. Adding `reasoning_traces` as `prov:Activity`
//! nodes (as `get_provenance` already does) is a natural follow-up once
//! there's a concrete consumer that needs the activity-level detail.

/// The PROV-O namespace (W3C PROV-O section 4; `http`, not `https`).
pub const PROV_NAMESPACE: &str = "http://www.w3.org/ns/prov#";

/// EpiGraph's record vocabulary: every key of an export that is neither a
/// JSON-LD keyword nor a `prov:` term expands into it.
pub const EPIGRAPH_RR_VOCAB: &str = "https://w3id.org/epigraph/ns/rr#";

/// The record kinds an export names by compact IRI (`claim:<uuid>`, ...).
/// [`prov_context`] declares each as the prefix `<base>/r/<kind>/`, so the
/// ids expand to the issuing instance's record IRIs.
pub const RECORD_KINDS: [&str; 3] = ["claim", "edge", "agent"];

/// The deployment's public origin, under which an export mints its record
/// IRIs (`<base>/r/<kind>/<uuid>`): an absolute `http(s)` URL with a host,
/// no userinfo, no query and no fragment; a trailing `/` is dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordIriBase(String);

impl RecordIriBase {
    /// Parse a configured base (e.g. `EPIGRAPH_PUBLIC_BASE_URL`).
    ///
    /// # Errors
    /// A message naming the value when it is not an absolute `http(s)` URL
    /// with a host, or carries a query, a fragment or a character an IRI
    /// may not hold. A base with userinfo (`https://user:pass@host`) is
    /// refused without naming the value: the base is minted into every
    /// exported IRI, so a credential in it would ship in every export.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let base = raw.trim().trim_end_matches('/');
        let rest = base
            .strip_prefix("https://")
            .or_else(|| base.strip_prefix("http://"));
        if rest.is_some_and(|r| r.split('/').next().is_some_and(|auth| auth.contains('@'))) {
            return Err(
                "a record IRI base must not carry userinfo (user:password@) in its authority"
                    .to_string(),
            );
        }
        let well_formed = rest.is_some_and(|r| !r.is_empty() && !r.starts_with('/'))
            && !base.chars().any(|c| {
                c.is_whitespace()
                    || c.is_control()
                    || matches!(
                        c,
                        '?' | '#' | '"' | '<' | '>' | '\\' | '{' | '}' | '|' | '^' | '`'
                    )
            });
        if well_formed {
            Ok(Self(base.to_string()))
        } else {
            Err(format!(
                "a record IRI base must be an absolute http(s) URL with a host and no query \
                 or fragment, got {raw:?}"
            ))
        }
    }

    /// The base, without a trailing `/`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The namespace of one record kind: `<base>/r/<kind>/`.
    #[must_use]
    pub fn kind_namespace(&self, kind: &str) -> String {
        format!("{}/r/{kind}/", self.0)
    }
}

/// The inline JSON-LD 1.1 `@context` of an export (backlog fd501d58).
///
/// A string `@context` is a REMOTE context a processor must fetch, and the
/// PROV namespace is not a context document, so a bare
/// `"@context": "https://www.w3.org/ns/prov#"` declares nothing: `prov:`
/// and the `claim:`/`edge:`/`agent:` ids read as IRIs of unknown schemes,
/// identical in every instance's export. This context declares:
///
/// * `prov` as [`PROV_NAMESPACE`];
/// * each of [`RECORD_KINDS`] as `<base>/r/<kind>/`, so `claim:<uuid>`
///   expands to the issuing instance's record IRI;
/// * `@vocab` as [`EPIGRAPH_RR_VOCAB`], so the plain keys (`content`,
///   `truncated`, `candidate_state`, ...) are properties rather than dropped on expansion;
/// * `entities`, `agents` and `relations` as aliases of `@included`, so the
///   node objects they list are nodes of the graph;
/// * `@id` coercion on the keys whose values are node references
///   (`root_claim`, `prov:entity`, `prov:agent`, `prov:generatedEntity`,
///   `prov:usedEntity`) and `@vocab` coercion on `predicate`, whose value is
///   a `prov:` term.
#[must_use]
pub fn prov_context(base: &RecordIriBase) -> serde_json::Value {
    let mut ctx = base_context(&RECORD_KINDS, Some(base));
    for list in ["entities", "agents", "relations"] {
        ctx.insert(list.into(), "@included".into());
    }
    for reference in [
        "root_claim",
        "prov:entity",
        "prov:agent",
        "prov:generatedEntity",
        "prov:usedEntity",
    ] {
        ctx.insert(reference.into(), serde_json::json!({"@type": "@id"}));
    }
    ctx.insert("predicate".into(), serde_json::json!({"@type": "@vocab"}));
    serde_json::Value::Object(ctx)
}

/// The record kinds a lineage bundle (MCP `get_provenance`) names by compact
/// IRI.
pub const LINEAGE_RECORD_KINDS: [&str; 3] = ["claim", "evidence", "trace"];

/// The inline JSON-LD 1.1 `@context` of a lineage bundle (MCP
/// `get_provenance`), for the reasons [`prov_context`] gives (backlog
/// fd501d58). It declares `prov` and `@vocab` as that context does, plus:
///
/// * each of [`LINEAGE_RECORD_KINDS`] as `<base>/r/<kind>/`, or, on an
///   instance with no public base (`None`), as `urn:uuid:`, so the ids are
///   absolute either way and never name an origin nobody configured;
/// * `entities` as an alias of `@included`;
/// * `@id` coercion on `root_claim`, `claim_id`, `parent_ids`,
///   `evidence_ids`, `parent_trace_ids` and, as an ordered list,
///   `topological_order`;
/// * `dataset`, a structured field copied from the evidence row, as a JSON
///   literal.
#[must_use]
pub fn lineage_context(base: Option<&RecordIriBase>) -> serde_json::Value {
    let mut ctx = base_context(&LINEAGE_RECORD_KINDS, base);
    ctx.insert("entities".into(), "@included".into());
    for reference in [
        "root_claim",
        "claim_id",
        "parent_ids",
        "evidence_ids",
        "parent_trace_ids",
    ] {
        ctx.insert(reference.into(), serde_json::json!({"@type": "@id"}));
    }
    ctx.insert(
        "topological_order".into(),
        serde_json::json!({"@type": "@id", "@container": "@list"}),
    );
    ctx.insert("dataset".into(), serde_json::json!({"@type": "@json"}));
    serde_json::Value::Object(ctx)
}

/// What every context here declares: the JSON-LD version, `@vocab`, `prov`
/// and one prefix per record kind (`urn:uuid:` without a base).
fn base_context(
    kinds: &[&str],
    base: Option<&RecordIriBase>,
) -> serde_json::Map<String, serde_json::Value> {
    let mut ctx = serde_json::Map::new();
    ctx.insert("@version".into(), serde_json::json!(1.1));
    ctx.insert("@vocab".into(), EPIGRAPH_RR_VOCAB.into());
    ctx.insert("prov".into(), PROV_NAMESPACE.into());
    for kind in kinds {
        let namespace = base.map_or_else(|| "urn:uuid:".to_string(), |b| b.kind_namespace(kind));
        ctx.insert((*kind).into(), namespace.into());
    }
    ctx
}

/// Map an internal `edges.relationship` value to its PROV-O predicate,
/// for use in exported JSON-LD only. Returns `None` for relationship types
/// that have no natural PROV-O analogue (the caller should fall back to a
/// generic `prov:wasInfluencedBy` or skip the edge).
///
/// Both historical/current spellings are accepted where the schema has
/// carried more than one (`derived_from` is the canonical value in
/// `VALID_RELATIONSHIPS`; `derives_from` shows up in older docs/specs).
#[must_use]
pub fn relationship_to_prov_predicate(relationship: &str) -> Option<&'static str> {
    match relationship {
        "derived_from" | "derives_from" => Some("prov:wasDerivedFrom"),
        "supersedes" => Some("prov:wasRevisionOf"),
        "asserts" | "authored_by" | "attributed_to" | "ATTRIBUTED_TO" => {
            Some("prov:wasAttributedTo")
        }
        "associated_with" => Some("prov:wasAssociatedWith"),
        "generated" => Some("prov:wasGeneratedBy"),
        "uses_evidence" | "used" => Some("prov:used"),
        "based_on" => Some("prov:wasDerivedFrom"),
        _ => None,
    }
}

/// `edges.relationship` values are not all written in the same direction.
/// `derived_from`-family edges (and everything else this module maps) point
/// **ancestor -> descendant** (`source_id` = the older/ancestor claim,
/// `target_id` = the newer/descendant claim) — this is the convention
/// `LineageRepository`'s recursive CTEs assume. `supersedes` is the
/// opposite: both production write paths
/// (`ClaimRepository::supersede` and `ClaimRepository::evolve_step`) insert
/// it as `source_id` = the *new* claim, `target_id` = the claim being
/// superseded. `based_on` is too: the relation registry writes it derived ->
/// original, so its source is the `prov:wasDerivedFrom` subject. This helper returns, for a mapped relationship, which edge
/// endpoint is the PROV-O "generated" (newer) entity and which is the
/// "used" (older/source) entity — so callers don't have to hardcode the
/// direction per relationship type at each call site.
fn prov_relation_endpoints(
    relationship: &str,
    source_id: uuid::Uuid,
    target_id: uuid::Uuid,
) -> (uuid::Uuid, uuid::Uuid) {
    if matches!(relationship, "supersedes" | "based_on") {
        // supersedes: source = new claim (generated), target = old claim
        // (used). based_on (relation registry, backlog 0bd0d926): source =
        // the derived entity, target = the one it was derived from.
        (source_id, target_id)
    } else {
        // derived_from / derives_from / generated / uses_evidence:
        // source = ancestor (used), target = descendant (generated).
        (target_id, source_id)
    }
}

/// Bounds on one export. [`Self::default`] is unbounded: a caller passes it
/// only on an explicit opt-in (the operator CLI's `--unbounded`). The MCP tool
/// and the CLI by default pass finite limits, because the walk has no row cap
/// of its own and every kept claim costs about two statements plus its full
/// content.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProvExportLimits {
    /// Most claims kept as entities, nearest-first: the root, then its
    /// ancestors by ascending depth, then one-hop `supersedes` predecessors.
    /// Applied before any per-claim statement, and counted over claims the
    /// viewer can READ only, so a hidden candidate never takes a slot and
    /// never sets `truncated`.
    pub max_nodes: Option<usize>,
    /// Most characters of each entity's `content`. A clipped entity carries
    /// `content_truncated: true` and the original `content_chars`.
    pub max_content_chars: Option<usize>,
}

/// `content` cut to `max` characters (not bytes), and whether it was cut.
fn clip_content(content: String, max: Option<usize>) -> (String, Option<usize>) {
    match max {
        Some(max) => {
            let chars = content.chars().count();
            if chars > max {
                (content.chars().take(max).collect(), Some(chars))
            } else {
                (content, None)
            }
        }
        None => (content, None),
    }
}

/// Build a PROV-O JSON-LD document describing the provenance of
/// `root_claim_id`: the claim itself, every ancestor claim reachable over
/// claim-to-claim edges INTO it (recursively, up to `max_depth`, default 100
/// as in [`epigraph_db::LineageRepository::get_lineage`]), one hop of
/// `supersedes` predecessors for each of those claims, the edges between
/// them mapped to PROV-O predicates, and the authoring agent of each claim as
/// a `prov:Agent`.
///
/// # What the walk follows
///
/// Edges in force only, here and in every relation the export states: a
/// retracted edge brings in no ancestor and no `supersedes` predecessor, and
/// is not emitted.
///
/// [`epigraph_db::LineageRepository::get_ancestor_ids_probed`] walks incoming
/// claim-to-claim edges whose relationship is in
/// [`epigraph_db::ANCESTOR_ID_RELATIONSHIPS`]: the `derived_from` family this
/// module maps ([`epigraph_db::ANCESTOR_DERIVATION_RELATIONSHIPS`], matched in
/// exactly the lower-case spelling [`relationship_to_prov_predicate`] maps, so
/// an upper-case `DERIVED_FROM` paraphrase edge, written paraphrase -> source,
/// is not walked), plus the lineage relationships `get_provenance` walks
/// (`supports`, `elaborates`, `decomposes_to`, compared lower-cased as there).
/// A claim that only `refutes` or
/// `contradicts` an ancestor, or that `supersedes` one (a successor, not an
/// ancestor), is not walked, so it never takes a `max_nodes` slot from a
/// derivation ancestor (backlog 19d325d5). A `supports` / `elaborates` /
/// `decomposes_to` ancestor is in the export as a `prov:Entity` (with its
/// attribution), but its edge has no PROV-O predicate
/// ([`relationship_to_prov_predicate`]) and is omitted, so such an entity
/// carries no `prov:Relation` to the rest of the document.
///
/// # One relation per fact
///
/// One `(source, target, relationship)` fact can be stored as several edge
/// rows (the edges table has no triple uniqueness since migrations
/// 017/018/053). Each fact is emitted as ONE `prov:Relation`, named after the
/// first of its rows the export meets (backlog 11402482).
///
/// `supersedes` is only expanded one hop per claim (not recursively) in
/// this first pass — deeper supersession *chains* (claims that themselves
/// supersede a claim already reached via a supersedes edge) are a follow-up;
/// see the module's PR description.
///
/// # `truncated` and `depth_truncated`
///
/// The document's `truncated` is true iff the export is known to be
/// incomplete: `limits.max_nodes` cut the claim set, OR the walk stopped at
/// `max_depth` with a readable ancestor one layer past it. `depth_truncated`
/// is true iff the second cause holds (backlog 4caad789). Both count only
/// claims the viewer can READ, reached over edges it can read: the depth
/// probe runs through the walk's own predicates, so neither flag can reveal a
/// hidden claim. The probe layer's claims are never emitted.
///
/// This is **read-only**: it issues only `SELECT`s (via
/// `LineageRepository`, `EdgeRepository`, `ClaimRepository`,
/// `AgentDisclosureRepository`) and never writes to `edges` or `claims`. Internal
/// relationship strings in the DB are left exactly as they are; the PROV-O
/// predicate only ever appears in the returned JSON value.
///
/// Works for any claim's provenance — there is no filter on evidence type
/// or claim label. Computational-model claims (marked by
/// `evidence.evidence_type = 'computation'`) are simply one shape of input;
/// the exporter does not special-case them.
///
/// # Record IRIs
///
/// Ids stay compact (`claim:<uuid>`, `edge:<uuid>`, `agent:<uuid>`), and the
/// inline [`prov_context`] maps each kind to `<iri_base>/r/<kind>/`, so a
/// JSON-LD processor expands them to absolute record IRIs of the issuing
/// instance. An attribution has no row of its own, so it is a blank node.
///
/// # The caller's connection
///
/// Every statement runs on `conn`, which the caller stamps for `viewer`
/// (`ScopedPool::read_as` in a request handler, the maintenance connection in
/// the CLI). It took a raw pool until it was exposed over MCP: under FORCEd
/// row security a raw application-login pool admits public rows only, so a
/// member's own group-private ancestors would have silently dropped out of
/// the export while the in-query viewer predicate admitted them.
///
/// # A claim the viewer cannot read is absent everywhere
///
/// A claim id is emitted only once [`ClaimRepository::get_by_ids_with_labels`](epigraph_db::ClaimRepository::get_by_ids_with_labels)
/// has returned it for `viewer`: as an entity, an attribution, or an endpoint
/// of a relation. A `supersedes` edge the viewer can see may still point at a
/// claim it cannot (an edge is visible on its own row, not its endpoints'),
/// so relation endpoints are checked against the KEPT readable set, never
/// against the candidate set, which would print a hidden claim's id in a
/// relation.
///
/// # Statements
///
/// One read of the database clock, one ancestor walk, one `get_by_source` per kept ancestor (reused for that
/// claim's relations), one batched readability read, then per kept claim one
/// `get_by_target` (plus a `get_by_source` for a supersedes predecessor) and
/// one agent read per distinct author: about `2 * max_nodes + 3`.
///
/// # Errors
/// Returns [`epigraph_db::DbError`] if any underlying repository call fails.
pub async fn export_provenance_prov_o(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    root_claim_id: uuid::Uuid,
    max_depth: Option<i32>,
    limits: ProvExportLimits,
    iri_base: &RecordIriBase,
) -> Result<serde_json::Value, epigraph_db::DbError> {
    use epigraph_db::{
        CandidateStateRepository, ClaimRepository, EdgeRepository, LineageRepository,
    };
    use std::collections::{HashMap, HashSet};

    // --- Pass 1: assemble the candidate claim set -----------------------
    //
    // `get_ancestor_ids` walks every incoming claim-to-claim edge (see the
    // doc comment); it includes the root itself and returns ancestors-first
    // (descending depth), so reversed it is nearest-first. It does NOT reach
    // a claim's supersedes-predecessor, because that edge's *target* (the old
    // claim) is never itself an edge *source* pointing at something already
    // in the lineage — the direction is inverted relative to what the CTE
    // looks for. So we add supersedes targets explicitly, one hop per claim
    // already in the set.
    let walk =
        LineageRepository::get_ancestor_ids_probed(&mut *conn, viewer, root_claim_id, max_depth)
            .await?;
    let depth_truncated = walk.truncated_by_depth;
    let mut claim_ids = walk.ids;
    claim_ids.reverse();
    claim_ids.retain(|id| *id != root_claim_id);
    claim_ids.insert(0, root_claim_id);

    // The node cap, BEFORE any per-claim statement, nearest-first. Every id
    // the walk returned is readable (it filters claims and edges for the
    // viewer), so this cut counts readable claims only.
    let mut truncated = depth_truncated;
    if let Some(n) = limits.max_nodes {
        if claim_ids.len() > n {
            claim_ids.truncate(n);
            truncated = true;
        }
    }

    // The clock the walk's own in-force test read, for the edge rows below.
    let now = EdgeRepository::db_now(&mut *conn).await?;
    let mut outgoing_by_claim: HashMap<uuid::Uuid, Vec<epigraph_db::EdgeRow>> = HashMap::new();
    let mut supersedes_targets = Vec::new();
    for &claim_id in &claim_ids {
        let outgoing = EdgeRepository::get_by_source(&mut *conn, viewer, claim_id, "claim").await?;
        for edge in &outgoing {
            if edge.target_type == "claim"
                && edge.relationship == "supersedes"
                && !edge.retired_at(now)
                && !claim_ids.contains(&edge.target_id)
                && !supersedes_targets.contains(&edge.target_id)
            {
                supersedes_targets.push(edge.target_id);
            }
        }
        outgoing_by_claim.insert(claim_id, outgoing);
    }
    claim_ids.extend(supersedes_targets);

    // --- Pass 2: emit entities, agents, and relations -------------------

    // Pass 2a: keep only the candidates this viewer can READ (one batched
    // statement), in candidate order. A candidate reached through a visible
    // edge to a hidden claim (a supersedes target) is dropped here, before
    // any of its ids can be printed, and before the cap counts it.
    let mut fetched: HashMap<uuid::Uuid, epigraph_core::Claim> =
        ClaimRepository::get_by_ids_with_labels(&mut *conn, viewer, &claim_ids)
            .await?
            .into_iter()
            .map(|(claim, _labels)| (claim.id.into(), claim))
            .collect();
    let mut readable: Vec<(uuid::Uuid, epigraph_core::Claim)> = claim_ids
        .iter()
        .filter_map(|id| fetched.remove(id).map(|claim| (*id, claim)))
        .collect();
    if let Some(n) = limits.max_nodes {
        if readable.len() > n {
            readable.truncate(n);
            truncated = true;
        }
    }
    let entity_ids: Vec<uuid::Uuid> = readable.iter().map(|(id, _)| *id).collect();
    let readable_ids: HashSet<uuid::Uuid> = entity_ids.iter().copied().collect();

    let mut entities = Vec::new();
    let mut agents_seen = HashSet::new();
    let mut agent_entities = Vec::new();
    let mut relations = Vec::new();
    // Keyed on the FACT, not the row: parallel rows of one
    // `(source, target, relationship)` are one relation. Each keeps its place
    // in `relations` and the ids of its rows.
    let mut facts_seen: HashMap<(uuid::Uuid, uuid::Uuid, String), usize> = HashMap::new();
    let mut fact_rows: Vec<(usize, Vec<uuid::Uuid>)> = Vec::new();

    for (claim_id, claim) in readable {
        let (content, content_chars) = clip_content(claim.content, limits.max_content_chars);
        let mut entity = serde_json::json!({
            "@id": format!("claim:{claim_id}"),
            "@type": "prov:Entity",
            "content": content,
            "truth_value": claim.truth_value.value(),
        });
        if let Some(chars) = content_chars {
            entity["content_truncated"] = serde_json::Value::Bool(true);
            entity["content_chars"] = serde_json::json!(chars);
        }
        entities.push(entity);

        let agent_uuid: uuid::Uuid = claim.agent_id.into();
        if agents_seen.insert(agent_uuid) {
            // The name through migration 309's rule on the caller's stamped
            // connection (spec 7 row G1). A filer of a claim the caller reads
            // is named by the rule's claim arms; the CLI's maintenance session
            // is the privileged arm.
            if let Some(display_name) =
                epigraph_db::AgentDisclosureRepository::names(&mut *conn, &[agent_uuid])
                    .await?
                    .remove(&agent_uuid)
            {
                agent_entities.push(serde_json::json!({
                    "@id": format!("agent:{agent_uuid}"),
                    "@type": "prov:Agent",
                    "display_name": display_name,
                }));
            }
        }
        relations.push(serde_json::json!({
            "@id": format!("_:attribution-{claim_id}"),
            "@type": "prov:Attribution",
            "prov:entity": format!("claim:{claim_id}"),
            "prov:agent": format!("agent:{agent_uuid}"),
            "predicate": "prov:wasAttributedTo",
        }));

        // Collect claim-to-claim edges touching this claim from both
        // directions — `derived_from` edges have this claim as the
        // `target_id` (see doc comment on `prov_relation_endpoints`),
        // `supersedes` edges have this claim as the `source_id`. The outgoing
        // half was fetched in pass 1 for every ancestor; only a supersedes
        // predecessor needs it fetched here. Dedup by fact (source, target,
        // relationship): a claim can appear on both sides across the loop
        // (e.g. the root is both a target of its ancestor's edge and a source
        // of its own supersedes edge), and one fact can have several rows.
        let outgoing = match outgoing_by_claim.remove(&claim_id) {
            Some(edges) => edges,
            None => EdgeRepository::get_by_source(&mut *conn, viewer, claim_id, "claim").await?,
        };
        let mut claim_edges =
            EdgeRepository::get_by_target(&mut *conn, viewer, claim_id, "claim").await?;
        claim_edges.extend(outgoing);

        for edge in claim_edges {
            // A relation the registry types (backlog 0bd0d926) is read only
            // between the entity types it names: a stored claim -> claim
            // `associated_with` is not an activity's association with an agent.
            if edge.retired_at(now)
                || edge.source_type != "claim"
                || edge.target_type != "claim"
                || !readable_ids.contains(&edge.source_id)
                || !readable_ids.contains(&edge.target_id)
                || !epigraph_core::relation_registry::admits(
                    &edge.relationship,
                    &edge.source_type,
                    &edge.target_type,
                )
            {
                continue;
            }
            let Some(predicate) = relationship_to_prov_predicate(&edge.relationship) else {
                continue;
            };
            let fact = (edge.source_id, edge.target_id, edge.relationship.clone());
            if let Some(seen) = facts_seen.get(&fact) {
                fact_rows[*seen].1.push(edge.id);
                continue;
            }
            facts_seen.insert(fact, fact_rows.len());
            fact_rows.push((relations.len(), vec![edge.id]));
            let (generated, used) =
                prov_relation_endpoints(&edge.relationship, edge.source_id, edge.target_id);
            relations.push(serde_json::json!({
                "@id": format!("edge:{}", edge.id),
                "@type": "prov:Relation",
                "prov:generatedEntity": format!("claim:{generated}"),
                "prov:usedEntity": format!("claim:{used}"),
                "predicate": predicate,
                "source_relationship": edge.relationship,
            }));
        }
    }

    // Rows that are not committed (migration 417) carry their state: an entity
    // by its claim, a relation when none of its rows is committed (else it is
    // named by one that is).
    let edges: Vec<uuid::Uuid> = fact_rows.iter().flat_map(|(_, ids)| ids.clone()).collect();
    let uncommitted =
        CandidateStateRepository::uncommitted_among(&mut *conn, viewer, &entity_ids, &edges)
            .await?;
    for (claim_id, entity) in entity_ids.iter().zip(&mut entities) {
        if let Some(state) = uncommitted.state_of(*claim_id) {
            entity["candidate_state"] = state.into();
        }
    }
    for (at, ids) in fact_rows {
        if let Some(live) = ids.iter().find(|id| !uncommitted.contains(**id)) {
            relations[at]["@id"] = format!("edge:{live}").into();
        } else if let Some(state) = ids.first().and_then(|id| uncommitted.state_of(*id)) {
            relations[at]["candidate_state"] = state.into();
        }
    }

    Ok(serde_json::json!({
        "@context": prov_context(iri_base),
        "root_claim": format!("claim:{root_claim_id}"),
        "truncated": truncated,
        "depth_truncated": depth_truncated,
        "entities": entities,
        "agents": agent_entities,
        "relations": relations,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `based_on` is written derived -> original, so the derived entity (the
    /// `prov:wasDerivedFrom` subject) is the edge's source, as for
    /// `supersedes`; `derived_from` runs ancestor -> descendant.
    #[test]
    fn based_on_derives_its_source_from_its_target() {
        let (s, t) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        assert_eq!(prov_relation_endpoints("based_on", s, t), (s, t));
        assert_eq!(prov_relation_endpoints("supersedes", s, t), (s, t));
        assert_eq!(prov_relation_endpoints("derived_from", s, t), (t, s));
    }

    #[test]
    fn maps_derived_from_to_prov_was_derived_from() {
        assert_eq!(
            relationship_to_prov_predicate("derived_from"),
            Some("prov:wasDerivedFrom")
        );
    }

    #[test]
    fn maps_legacy_derives_from_spelling_to_prov_was_derived_from() {
        assert_eq!(
            relationship_to_prov_predicate("derives_from"),
            Some("prov:wasDerivedFrom")
        );
    }

    #[test]
    fn maps_supersedes_to_prov_was_revision_of() {
        assert_eq!(
            relationship_to_prov_predicate("supersedes"),
            Some("prov:wasRevisionOf")
        );
    }

    #[test]
    fn maps_attributed_to_to_prov_was_attributed_to() {
        assert_eq!(
            relationship_to_prov_predicate("attributed_to"),
            Some("prov:wasAttributedTo")
        );
    }

    #[test]
    fn content_is_clipped_by_characters_not_bytes() {
        // 'é' is two bytes; a byte-indexed cut at 2 would split it.
        let (clipped, chars) = clip_content("aébéc".to_string(), Some(2));
        assert_eq!(clipped, "aé");
        assert_eq!(chars, Some(5));
        let (kept, none) = clip_content("abc".to_string(), Some(3));
        assert_eq!((kept.as_str(), none), ("abc", None));
        let (kept, none) = clip_content("abcdef".to_string(), None);
        assert_eq!((kept.as_str(), none), ("abcdef", None));
    }

    /// Every claim-to-claim derivation relationship this module maps (all but
    /// `supersedes`, which the export expands by its own outgoing hop, and the
    /// claim-to-agent attribution names) is one the ancestor walk follows, so
    /// a mapped derivation ancestor is never silently out of the walk.
    #[test]
    fn the_ancestor_walk_follows_every_mapped_derivation_relationship() {
        for r in ["derived_from", "derives_from", "generated", "uses_evidence"] {
            assert!(relationship_to_prov_predicate(r).is_some(), "{r} is mapped");
            assert!(
                epigraph_db::ANCESTOR_ID_RELATIONSHIPS.contains(&r)
                    && epigraph_db::ANCESTOR_DERIVATION_RELATIONSHIPS.contains(&r),
                "{r} is walked, in the exactly-matched derivation family"
            );
        }
        for r in epigraph_db::ANCESTOR_DERIVATION_RELATIONSHIPS {
            assert!(
                relationship_to_prov_predicate(r).is_some(),
                "{r} is matched exactly, so it must be the spelling the mapping maps"
            );
        }
        for r in [
            "refutes",
            "contradicts",
            "supersedes",
            "CORROBORATES",
            "corroborates",
            "DERIVED_FROM",
        ] {
            assert!(
                !epigraph_db::ANCESTOR_ID_RELATIONSHIPS.contains(&r),
                "{r} is not ancestry"
            );
        }
    }

    #[test]
    fn unknown_relationship_maps_to_none() {
        assert_eq!(relationship_to_prov_predicate("relates_to"), None);
    }

    #[test]
    fn record_iri_base_accepts_an_http_origin_and_drops_the_trailing_slash() {
        let base = RecordIriBase::parse(" https://graph.example/ ").unwrap();
        assert_eq!(base.as_str(), "https://graph.example");
        assert_eq!(
            base.kind_namespace("claim"),
            "https://graph.example/r/claim/"
        );
        let mounted = RecordIriBase::parse("http://graph.example:8080/epi").unwrap();
        assert_eq!(
            mounted.kind_namespace("edge"),
            "http://graph.example:8080/epi/r/edge/"
        );
    }

    #[test]
    fn record_iri_base_rejects_what_cannot_prefix_an_iri() {
        for bad in [
            "",
            "graph.example",
            "ftp://graph.example",
            "https://",
            "https:///path",
            "https://graph.example/?q=1",
            "https://graph.example/#frag",
            "https://graph example",
            "https://graph.example/<x>",
        ] {
            assert!(RecordIriBase::parse(bad).is_err(), "accepted {bad:?}");
        }
    }

    /// The base is minted into every exported IRI, so userinfo in it would
    /// ship a credential in every export; the refusal does not echo it.
    #[test]
    fn record_iri_base_rejects_userinfo_without_echoing_it() {
        let pw = "not-a-real-pw";
        for bad in [
            format!("https://user:{pw}@graph.example"),
            "http://user@graph.example:8080/epi".to_string(),
            "https://@graph.example".to_string(),
        ] {
            let err = RecordIriBase::parse(&bad).expect_err(&bad);
            assert!(err.contains("userinfo"), "{bad:?}: {err}");
            assert!(!err.contains(pw), "{bad:?}: the refusal echoes it: {err}");
        }
        // An `@` after the authority is a path character, not userinfo.
        assert!(RecordIriBase::parse("https://graph.example/@epi").is_ok());
    }

    /// The context is inline (a string `@context` is a remote load) and
    /// declares every prefix an export uses.
    #[test]
    fn the_context_is_inline_and_declares_every_prefix_the_export_uses() {
        let base = RecordIriBase::parse("https://graph.example").unwrap();
        let ctx = prov_context(&base);
        let ctx = ctx.as_object().expect("an inline context object");
        assert_eq!(ctx["prov"], PROV_NAMESPACE);
        assert_eq!(ctx["claim"], "https://graph.example/r/claim/");
        assert_eq!(ctx["edge"], "https://graph.example/r/edge/");
        assert_eq!(ctx["agent"], "https://graph.example/r/agent/");
        assert_eq!(ctx["@version"], serde_json::json!(1.1));
        for list in ["entities", "agents", "relations"] {
            assert_eq!(ctx[list], "@included", "{list}");
        }
        for reference in ["root_claim", "prov:entity", "prov:agent"] {
            assert_eq!(ctx[reference]["@type"], "@id", "{reference}");
        }
    }
}
