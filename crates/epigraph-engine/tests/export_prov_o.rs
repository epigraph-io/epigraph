//! Regression test: PROV-O export maps internal edge relationship names to
//! PROV-O predicates and leaves `edges.relationship` in the database
//! completely unchanged (export-time-only serialization, never a live
//! rename).
//!
//! Fixture graph:
//!
//!   root_claim  -- derived_from --> child_claim   (child derives from root)
//!   child_claim -- supersedes   --> prior_claim    (child supersedes prior)
//!
//! `derived_from`: `source_id = <ancestor>`, `target_id = <descendant>` —
//! matches `LineageRepository`'s recursive CTEs (`get_lineage`,
//! `get_ancestor_ids`), which walk `edges e ON e.source_id = c.id ... JOIN
//! lineage l ON e.target_id = l.id`, i.e. an ancestor is reached by an edge
//! whose `source_id` is the ancestor and whose `target_id` is the
//! already-known (descendant) claim.
//!
//! `supersedes`: the OPPOSITE direction — `source_id = <new/current claim>`,
//! `target_id = <old/superseded claim>`. This is not a choice made for this
//! module; it is how the two production write paths
//! (`ClaimRepository::supersede` and `ClaimRepository::evolve_step`) both
//! actually insert the edge (`source_id` bound to the newly-inserted claim,
//! `target_id` bound to the claim being superseded). The fixture mirrors
//! real data rather than the more "natural"-looking old-to-new direction.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_engine::export::prov::{
    export_provenance_prov_o, ProvExportLimits, RecordIriBase, PROV_NAMESPACE,
};
use sqlx::PgPool;
use uuid::Uuid;

/// The public base every export in this file mints its record IRIs under.
const TEST_BASE: &str = "https://test.example";

fn test_base() -> RecordIriBase {
    RecordIriBase::parse(TEST_BASE).expect("test base")
}

async fn insert_agent(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO agents (id, public_key, display_name, created_at, updated_at)
         VALUES ($1, sha256($1::text::bytea), 'export-test-agent', NOW(), NOW())",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("insert agent");
    id
}

async fn insert_claim(pool: &PgPool, agent: Uuid, content: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id)
         VALUES ($1, $2, sha256($1::text::bytea), 0.7, $3)",
    )
    .bind(id)
    .bind(content)
    .bind(agent)
    .execute(pool)
    .await
    .expect("insert claim");
    id
}

async fn insert_edge(pool: &PgPool, source: Uuid, target: Uuid, relationship: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship)
         VALUES ($1, $2, 'claim', $3, 'claim', $4)",
    )
    .bind(id)
    .bind(source)
    .bind(target)
    .bind(relationship)
    .execute(pool)
    .await
    .expect("insert edge");
    id
}

#[sqlx::test(migrations = "../../migrations")]
async fn export_maps_predicates_and_leaves_edges_relationship_column_unchanged(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;

    let agent = insert_agent(&pool).await;
    let root_claim = insert_claim(&pool, agent, "Root: computational model baseline").await;
    let prior_claim = insert_claim(&pool, agent, "Prior version of the derived claim").await;
    let child_claim = insert_claim(&pool, agent, "Derived claim under test").await;

    let derives_edge_id = insert_edge(&pool, root_claim, child_claim, "derived_from").await;
    // Real direction (see module doc comment above): source = new claim,
    // target = superseded claim.
    let supersedes_edge_id = insert_edge(&pool, child_claim, prior_claim, "supersedes").await;

    let mut conn = pool.acquire().await.expect("acquire");
    let document = export_provenance_prov_o(
        &mut conn,
        &viewer,
        child_claim,
        Some(5),
        ProvExportLimits::default(),
        &test_base(),
    )
    .await
    .expect("export should succeed");

    // All three claims — root (ancestor), child (root of the export), and
    // prior (reached only via the one-hop supersedes expansion) — must be
    // present as entities. `prior_claim` is the case that proves the
    // one-hop supersedes expansion works: `get_ancestor_ids` alone would
    // never surface it (see module doc comment).
    let entities = document["entities"].as_array().expect("entities array");
    let entity_ids: Vec<&str> = entities
        .iter()
        .map(|e| e["@id"].as_str().unwrap())
        .collect();
    assert!(entity_ids.contains(&format!("claim:{root_claim}").as_str()));
    assert!(entity_ids.contains(&format!("claim:{child_claim}").as_str()));
    assert!(
        entity_ids.contains(&format!("claim:{prior_claim}").as_str()),
        "prior_claim must be reachable via the one-hop supersedes expansion, got entities: {entity_ids:?}"
    );

    // The exported JSON-LD must carry the PROV-O predicates, not the
    // internal relationship strings, and — critically — with the correct
    // subject/object direction per relationship type (derived_from and
    // supersedes are inverted in the underlying edges table).
    let relations = document["relations"].as_array().expect("relations array");

    let derived_from_relation = relations
        .iter()
        .find(|r| r["predicate"] == "prov:wasDerivedFrom")
        .unwrap_or_else(|| panic!("expected a prov:wasDerivedFrom relation, got: {relations:?}"));
    assert_eq!(
        derived_from_relation["prov:generatedEntity"],
        format!("claim:{child_claim}"),
        "child_claim (the newer claim) must be the generated entity for wasDerivedFrom"
    );
    assert_eq!(
        derived_from_relation["prov:usedEntity"],
        format!("claim:{root_claim}"),
        "root_claim (the ancestor) must be the used entity for wasDerivedFrom"
    );

    let supersedes_relation = relations
        .iter()
        .find(|r| r["predicate"] == "prov:wasRevisionOf")
        .unwrap_or_else(|| panic!("expected a prov:wasRevisionOf relation, got: {relations:?}"));
    assert_eq!(
        supersedes_relation["prov:generatedEntity"],
        format!("claim:{child_claim}"),
        "child_claim (the new claim) must be the generated entity for wasRevisionOf"
    );
    assert_eq!(
        supersedes_relation["prov:usedEntity"],
        format!("claim:{prior_claim}"),
        "prior_claim (the superseded claim) must be the used entity for wasRevisionOf"
    );

    // Re-query the edges table directly: the raw `relationship` column must
    // be untouched by the export call. This is the entire point of the
    // "export-time-only" claim — a live rename would show PROV-O strings
    // here instead.
    let derives_row: (String,) = sqlx::query_as("SELECT relationship FROM edges WHERE id = $1")
        .bind(derives_edge_id)
        .fetch_one(&pool)
        .await
        .expect("fetch derives edge");
    assert_eq!(derives_row.0, "derived_from");

    let supersedes_row: (String,) = sqlx::query_as("SELECT relationship FROM edges WHERE id = $1")
        .bind(supersedes_edge_id)
        .fetch_one(&pool)
        .await
        .expect("fetch supersedes edge");
    assert_eq!(supersedes_row.0, "supersedes");
}

// ---------------------------------------------------------------------------
// Bounds and walk set (backlog 4caad789, 19d325d5) and parallel rows (11402482)
// ---------------------------------------------------------------------------

/// A public claim-to-claim `relationship` edge `source -> target`, forced to
/// `('public', world)` so only the CLAIM predicate can hide an endpoint.
async fn public_edge(pool: &PgPool, source: Uuid, target: Uuid, relationship: &str) -> Uuid {
    let world = fixture::world_group(pool).await;
    let id = fixture::seed_edge_owned_by(pool, source, target, "public", world).await;
    sqlx::query("UPDATE edges SET relationship = $2 WHERE id = $1")
        .bind(id)
        .bind(relationship)
        .execute(pool)
        .await
        .expect("set relationship");
    id
}

async fn export_as(
    pool: &PgPool,
    viewer: &epigraph_db::visibility::Viewer,
    root: Uuid,
    max_depth: i32,
    max_nodes: Option<usize>,
) -> serde_json::Value {
    let mut conn = pool.acquire().await.expect("acquire");
    export_provenance_prov_o(
        &mut conn,
        viewer,
        root,
        Some(max_depth),
        ProvExportLimits {
            max_nodes,
            max_content_chars: None,
        },
        &test_base(),
    )
    .await
    .expect("export")
}

fn entity_set(doc: &serde_json::Value) -> std::collections::BTreeSet<String> {
    doc["entities"]
        .as_array()
        .expect("entities")
        .iter()
        .map(|e| e["@id"].as_str().unwrap().to_string())
        .collect()
}

fn claim_set(ids: &[Uuid]) -> std::collections::BTreeSet<String> {
    ids.iter().map(|id| format!("claim:{id}")).collect()
}

/// Two parallel rows of one `derived_from` fact (the edges table has no triple
/// uniqueness since migrations 017/018/053) are ONE `prov:Relation`.
#[sqlx::test(migrations = "../../migrations")]
async fn parallel_rows_of_one_fact_are_one_relation(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "prov-parallel").await;
    let root = fixture::seed_public_claim(&pool, agent, "parallel root").await;
    let anc = fixture::seed_public_claim(&pool, agent, "parallel ancestor").await;
    public_edge(&pool, anc, root, "derived_from").await;
    public_edge(&pool, anc, root, "derived_from").await;

    let viewer = fixture::public_viewer(&pool).await;
    let doc = export_as(&pool, &viewer, root, 5, None).await;
    let derived: Vec<_> = doc["relations"]
        .as_array()
        .expect("relations")
        .iter()
        .filter(|r| r["predicate"] == "prov:wasDerivedFrom")
        .collect();
    assert_eq!(
        derived.len(),
        1,
        "one derivation fact is one relation, whatever its row count: {doc}"
    );
    assert_eq!(entity_set(&doc), claim_set(&[root, anc]));
}

/// The walk follows DERIVATION edges only. Disputing neighbours (`refutes`,
/// `contradicts`) and a successor that `supersedes` the root (written
/// new -> old, so it is an incoming edge but not an ancestor) are not
/// ancestors; a `supports` ancestor still is. Under a node cap, the depth-2
/// derivation ancestor is kept instead of the depth-1 disputers.
#[sqlx::test(migrations = "../../migrations")]
async fn the_walk_follows_derivation_edges_only(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "prov-walkset").await;
    let root = fixture::seed_public_claim(&pool, agent, "walkset root").await;
    let a = fixture::seed_public_claim(&pool, agent, "walkset parent").await;
    let b = fixture::seed_public_claim(&pool, agent, "walkset grandparent").await;
    let refuter = fixture::seed_public_claim(&pool, agent, "walkset refuter").await;
    let contra = fixture::seed_public_claim(&pool, agent, "walkset contradicter").await;
    let successor = fixture::seed_public_claim(&pool, agent, "walkset successor").await;
    public_edge(&pool, a, root, "derived_from").await;
    public_edge(&pool, b, a, "derived_from").await;
    public_edge(&pool, refuter, root, "refutes").await;
    public_edge(&pool, contra, root, "contradicts").await;
    public_edge(&pool, successor, root, "supersedes").await;

    let viewer = fixture::public_viewer(&pool).await;
    let whole = export_as(&pool, &viewer, root, 5, None).await;
    assert_eq!(
        entity_set(&whole),
        claim_set(&[root, a, b]),
        "only derivation ancestors are in the export: {whole}"
    );

    let capped = export_as(&pool, &viewer, root, 5, Some(3)).await;
    assert_eq!(
        entity_set(&capped),
        claim_set(&[root, a, b]),
        "a capped export keeps the derivation ancestors, not disputing neighbours: {capped}"
    );
    assert_eq!(capped["truncated"], false, "nothing derivational was cut");

    // A `supports` ancestor is still lineage (as in `get_lineage`).
    let support = fixture::seed_public_claim(&pool, agent, "walkset support").await;
    public_edge(&pool, support, root, "supports").await;
    let with_support = export_as(&pool, &viewer, root, 5, None).await;
    assert!(
        entity_set(&with_support).contains(&format!("claim:{support}")),
        "a supports ancestor is still walked: {with_support}"
    );
}

/// Upper-case `DERIVED_FROM` is NOT the derivation `derived_from`: it is the
/// paraphrase edge, written paraphrase -> source atom (descendant -> origin),
/// and `epigraph_core::edge::relationships` says never to fold the pair. So
/// the walk must not take a paraphrase for an ancestor: not as an entity, and
/// not as the depth probe's evidence of a cut. Membership is asserted (not a
/// capped order), so the uuid order within a depth cannot make it pass.
#[sqlx::test(migrations = "../../migrations")]
async fn a_paraphrase_is_not_an_ancestor(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "prov-paraphrase").await;
    let root = fixture::seed_public_claim(&pool, agent, "paraphrase root atom").await;
    let parent = fixture::seed_public_claim(&pool, agent, "paraphrase compound parent").await;
    let derived = fixture::seed_public_claim(&pool, agent, "paraphrase derivation source").await;
    let probe = fixture::seed_public_claim(&pool, agent, "a paraphrase of the root").await;
    let parent_probe = fixture::seed_public_claim(&pool, agent, "a paraphrase of the parent").await;
    public_edge(&pool, parent, root, "decomposes_to").await;
    public_edge(&pool, derived, root, "derived_from").await;
    public_edge(&pool, probe, root, "DERIVED_FROM").await;
    public_edge(&pool, parent_probe, parent, "DERIVED_FROM").await;

    let viewer = fixture::public_viewer(&pool).await;
    let walked =
        epigraph_db::LineageRepository::get_ancestor_ids_probed(&pool, &viewer, root, Some(5))
            .await
            .expect("ancestor walk");
    let walked: std::collections::BTreeSet<Uuid> = walked.ids.into_iter().collect();
    assert_eq!(
        walked,
        [root, parent, derived].into_iter().collect(),
        "the decomposes_to parent and the derived_from source are ancestors; \
         the DERIVED_FROM paraphrases ({probe}, {parent_probe}) are not"
    );

    let doc = export_as(&pool, &viewer, root, 5, None).await;
    assert_eq!(
        entity_set(&doc),
        claim_set(&[root, parent, derived]),
        "{doc}"
    );

    // At max_depth 1 the only claim one layer further is the parent's
    // paraphrase, which is not an ancestor, so nothing was cut.
    let shallow = export_as(&pool, &viewer, root, 1, None).await;
    assert_eq!(
        entity_set(&shallow),
        claim_set(&[root, parent, derived]),
        "{shallow}"
    );
    assert_eq!(
        shallow["depth_truncated"], false,
        "a paraphrase past the depth is not a cut ancestor: {shallow}"
    );
}

/// `truncated` reports a depth cutoff: a readable ancestor one layer past
/// `max_depth` sets it (and `depth_truncated`); a lineage that ends exactly at
/// `max_depth` does not.
#[sqlx::test(migrations = "../../migrations")]
async fn a_depth_cutoff_is_reported(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "prov-depth").await;
    let root = fixture::seed_public_claim(&pool, agent, "depth root").await;
    let a = fixture::seed_public_claim(&pool, agent, "depth 1").await;
    let b = fixture::seed_public_claim(&pool, agent, "depth 2").await;
    let c = fixture::seed_public_claim(&pool, agent, "depth 3").await;
    public_edge(&pool, a, root, "derived_from").await;
    public_edge(&pool, b, a, "derived_from").await;
    public_edge(&pool, c, b, "derived_from").await;

    let viewer = fixture::public_viewer(&pool).await;
    let cut = export_as(&pool, &viewer, root, 2, None).await;
    assert_eq!(entity_set(&cut), claim_set(&[root, a, b]));
    assert_eq!(
        cut["truncated"], true,
        "depth 3 lies past max_depth 2: {cut}"
    );
    assert_eq!(cut["depth_truncated"], true, "{cut}");
    assert!(
        !cut.to_string().contains(&c.to_string()),
        "the probe layer is named nowhere: {cut}"
    );

    let exact = export_as(&pool, &viewer, root, 3, None).await;
    assert_eq!(entity_set(&exact), claim_set(&[root, a, b, c]));
    assert_eq!(exact["truncated"], false, "complete at depth 3: {exact}");
    assert_eq!(exact["depth_truncated"], false, "{exact}");
}

/// The depth probe counts READABLE ancestors only: a group-private ancestor
/// past `max_depth` sets the flag for a member and leaves it false for a
/// stranger, so the flag cannot reveal a hidden claim. The edges are forced
/// public, so only the claim predicate decides.
#[sqlx::test(migrations = "../../migrations")]
async fn a_hidden_ancestor_past_the_depth_sets_no_flag(pool: PgPool) {
    let (member, group) = fixture::seed_agent_with_group(&pool, "prov-depth-member").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "prov-depth-stranger").await;
    let root = fixture::seed_public_claim(&pool, member, "hidden-depth root").await;
    let a = fixture::seed_public_claim(&pool, member, "hidden-depth parent").await;
    let hidden = fixture::seed_group_claim(&pool, member, group, "hidden-depth private").await;
    public_edge(&pool, a, root, "derived_from").await;
    public_edge(&pool, hidden, a, "derived_from").await;

    let member_viewer = epigraph_db::visibility::Viewer::resolve(&pool, member)
        .await
        .expect("member");
    let doc = export_as(&pool, &member_viewer, root, 1, None).await;
    assert_eq!(
        doc["truncated"], true,
        "CALIBRATION: the member can read the ancestor past the cut: {doc}"
    );

    let stranger_viewer = epigraph_db::visibility::Viewer::resolve(&pool, stranger)
        .await
        .expect("stranger");
    let doc = export_as(&pool, &stranger_viewer, root, 1, None).await;
    assert_eq!(entity_set(&doc), claim_set(&[root, a]));
    assert_eq!(
        doc["truncated"], false,
        "the flag must not reveal a hidden ancestor past the cut: {doc}"
    );
    assert_eq!(doc["depth_truncated"], false, "{doc}");
}

/// A relation the registry types (backlog 0bd0d926) is exported only between
/// the entity types it names. `associated_with` runs from an activity to an
/// agent, so a claim -> claim row of it is not a `prov:wasAssociatedWith`
/// between two claims; the derivation fact beside it still is.
#[sqlx::test(migrations = "../../migrations")]
async fn a_wrong_typed_registered_relation_is_not_exported(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "prov-typed").await;
    let root = fixture::seed_public_claim(&pool, agent, "typed root").await;
    let anc = fixture::seed_public_claim(&pool, agent, "typed ancestor").await;
    public_edge(&pool, anc, root, "derived_from").await;
    let wrong = public_edge(&pool, anc, root, "associated_with").await;

    let viewer = fixture::public_viewer(&pool).await;
    let doc = export_as(&pool, &viewer, root, 5, None).await;
    let predicates: Vec<&str> = doc["relations"]
        .as_array()
        .expect("relations")
        .iter()
        .map(|r| r["predicate"].as_str().expect("predicate"))
        .collect();
    let count = |p: &str| predicates.iter().filter(|q| **q == p).count();
    assert_eq!(count("prov:wasDerivedFrom"), 1, "{doc}");
    assert_eq!(count("prov:wasAssociatedWith"), 0, "{doc}");
    assert!(
        !doc.to_string().contains(&format!("edge:{wrong}")),
        "the claim -> claim associated_with row is exported: {doc}"
    );
}

// ---------------------------------------------------------------------------
// Record IRIs under a declared context (backlog fd501d58)
// ---------------------------------------------------------------------------

/// IRI expansion as a JSON-LD 1.1 processor performs it (JSON-LD 1.1 API,
/// "IRI Expansion"), over the one inline context an export carries. It
/// REFUSES a non-object `@context`: a string context is a remote document a
/// processor must fetch, and the PROV namespace is not one, so under it
/// nothing in the export is declared.
struct InlineContext(serde_json::Map<String, serde_json::Value>);

impl InlineContext {
    fn of(doc: &serde_json::Value) -> Self {
        match &doc["@context"] {
            serde_json::Value::Object(ctx) => Self(ctx.clone()),
            other => panic!(
                "the export's @context must be an inline object declaring its prefixes; \
                 {other} is a remote context load that declares nothing"
            ),
        }
    }

    /// Expand `value`; `vocab` for keys, `@type` values and `@vocab`-coerced
    /// values, otherwise document-relative (an `@id`).
    fn expand(&self, value: &str, vocab: bool) -> String {
        if value.starts_with('@') || value.starts_with("_:") {
            return value.to_string();
        }
        if vocab {
            match self.0.get(value) {
                Some(serde_json::Value::String(iri)) => return iri.clone(),
                Some(serde_json::Value::Object(def)) => {
                    if let Some(serde_json::Value::String(iri)) = def.get("@id") {
                        return iri.clone();
                    }
                }
                _ => {}
            }
        }
        if let Some((prefix, suffix)) = value.split_once(':') {
            if !suffix.starts_with("//") {
                if let Some(serde_json::Value::String(ns)) = self.0.get(prefix) {
                    return format!("{ns}{suffix}");
                }
            }
            // Not a declared prefix: the value IS an IRI, of scheme `prefix`.
            return value.to_string();
        }
        if vocab {
            let Some(serde_json::Value::String(ns)) = self.0.get("@vocab") else {
                panic!("{value:?} is an undefined term: a processor drops it on expansion");
            };
            return format!("{ns}{value}");
        }
        value.to_string()
    }

    fn coercion(&self, key: &str) -> Option<&str> {
        self.0.get(key)?.get("@type")?.as_str()
    }

    /// An `@id`-coerced reference held under `key`, expanded.
    fn reference(&self, node: &serde_json::Value, key: &str) -> String {
        assert_eq!(
            self.coercion(key),
            Some("@id"),
            "{key} holds a node reference, so the context must coerce it to @id"
        );
        self.expand(node[key].as_str().expect("a reference string"), false)
    }
}

/// Backlog fd501d58: every id and reference of an export expands, under its
/// own context, to an absolute record IRI `<base>/r/<kind>/<uuid>`; every key
/// expands rather than being dropped; the PROV terms land in the PROV
/// namespace. Under the bare-string context the export used to carry, the
/// first assertion fails: nothing is declared.
#[sqlx::test(migrations = "../../migrations")]
async fn every_id_expands_to_an_absolute_record_iri(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "prov-iri").await;
    let root = fixture::seed_public_claim(&pool, agent, "iri root").await;
    let anc = fixture::seed_public_claim(&pool, agent, "iri ancestor").await;
    let prior = fixture::seed_public_claim(&pool, agent, "iri prior").await;
    let derived = public_edge(&pool, anc, root, "derived_from").await;
    let revised = public_edge(&pool, root, prior, "supersedes").await;

    let viewer = fixture::public_viewer(&pool).await;
    let doc = export_as(&pool, &viewer, root, 5, None).await;
    let ctx = InlineContext::of(&doc);
    let prov = |term: &str| format!("{PROV_NAMESPACE}{term}");
    let record = |kind: &str, id: Uuid| format!("{TEST_BASE}/r/{kind}/{id}");

    assert_eq!(ctx.reference(&doc, "root_claim"), record("claim", root));
    for key in doc.as_object().expect("document").keys() {
        let expanded = ctx.expand(key, true);
        if ["entities", "agents", "relations"].contains(&key.as_str()) {
            assert_eq!(expanded, "@included", "{key} lists nodes of the graph");
        }
    }

    let entities: std::collections::BTreeSet<String> = doc["entities"]
        .as_array()
        .expect("entities")
        .iter()
        .map(|e| {
            assert_eq!(
                ctx.expand(e["@type"].as_str().unwrap(), true),
                prov("Entity")
            );
            for key in e.as_object().unwrap().keys() {
                ctx.expand(key, true);
            }
            ctx.expand(e["@id"].as_str().unwrap(), false)
        })
        .collect();
    let want: std::collections::BTreeSet<String> = [root, anc, prior]
        .iter()
        .map(|id| record("claim", *id))
        .collect();
    assert_eq!(entities, want, "{doc}");

    for a in doc["agents"].as_array().expect("agents") {
        assert_eq!(
            ctx.expand(a["@type"].as_str().unwrap(), true),
            prov("Agent")
        );
        assert_eq!(
            ctx.expand(a["@id"].as_str().unwrap(), false),
            record("agent", agent)
        );
    }

    let relations = doc["relations"].as_array().expect("relations");
    let mut attributions = 0;
    let mut edges = std::collections::BTreeSet::new();
    for r in relations {
        for key in r.as_object().unwrap().keys() {
            ctx.expand(key, true);
        }
        assert_eq!(ctx.coercion("predicate"), Some("@vocab"));
        let predicate = ctx.expand(r["predicate"].as_str().unwrap(), true);
        assert!(predicate.starts_with(PROV_NAMESPACE), "{predicate}");
        let id = ctx.expand(r["@id"].as_str().unwrap(), false);
        match ctx.expand(r["@type"].as_str().unwrap(), true).as_str() {
            t if t == prov("Attribution") => {
                attributions += 1;
                assert!(id.starts_with("_:"), "an attribution has no row: {id}");
                assert!(want.contains(&ctx.reference(r, "prov:entity")), "{r}");
                assert_eq!(ctx.reference(r, "prov:agent"), record("agent", agent));
            }
            t if t == prov("Relation") => {
                assert!(
                    want.contains(&ctx.reference(r, "prov:generatedEntity")),
                    "{r}"
                );
                assert!(want.contains(&ctx.reference(r, "prov:usedEntity")), "{r}");
                edges.insert(id);
            }
            other => panic!("unexpected relation type {other}"),
        }
    }
    assert_eq!(attributions, 3, "one attribution per entity: {doc}");
    assert_eq!(
        edges,
        [record("edge", derived), record("edge", revised)]
            .into_iter()
            .collect(),
        "{doc}"
    );
}

/// Close the edge's validity window, as a retraction does.
async fn retract_edge(pool: &PgPool, edge: Uuid) {
    let n = sqlx::query("UPDATE edges SET valid_to = now() - interval '1 hour' WHERE id = $1")
        .bind(edge)
        .execute(pool)
        .await
        .expect("retract edge")
        .rows_affected();
    assert_eq!(n, 1, "the edge to retract must exist");
}

/// The export states the edges in force. A retracted `derived_from` brings in
/// no ancestor, a retracted `supersedes` no predecessor, and a retracted edge
/// between two exported claims is not a relation; the same edges in force are
/// all there.
#[sqlx::test(migrations = "../../migrations")]
async fn a_retracted_edge_is_not_exported(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "prov-retracted").await;
    let root = fixture::seed_public_claim(&pool, agent, "retracted root").await;
    let parent = fixture::seed_public_claim(&pool, agent, "retracted parent").await;
    let gone_parent = fixture::seed_public_claim(&pool, agent, "retracted ancestor").await;
    let gone_prior = fixture::seed_public_claim(&pool, agent, "retracted predecessor").await;
    public_edge(&pool, parent, root, "derived_from").await;
    let ancestor = public_edge(&pool, gone_parent, root, "derived_from").await;
    let supersedes = public_edge(&pool, root, gone_prior, "supersedes").await;
    let between = public_edge(&pool, parent, root, "uses_evidence").await;

    let viewer = fixture::public_viewer(&pool).await;
    let before = export_as(&pool, &viewer, root, 5, None).await;
    assert_eq!(
        entity_set(&before),
        claim_set(&[root, parent, gone_parent, gone_prior]),
        "CALIBRATION: every edge in force is followed: {before}"
    );
    let relation_ids = |doc: &serde_json::Value| -> std::collections::BTreeSet<String> {
        doc["relations"]
            .as_array()
            .expect("relations")
            .iter()
            .filter(|r| r["@type"] == "prov:Relation")
            .map(|r| r["@id"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(relation_ids(&before).len(), 4, "CALIBRATION: {before}");

    for edge in [ancestor, supersedes, between] {
        retract_edge(&pool, edge).await;
    }
    let after = export_as(&pool, &viewer, root, 5, None).await;
    assert_eq!(
        entity_set(&after),
        claim_set(&[root, parent]),
        "a claim reached only over a retracted edge is not in the export: {after}"
    );
    let left = relation_ids(&after);
    assert_eq!(
        left.len(),
        1,
        "only the relation in force is stated: {after}"
    );
    for edge in [ancestor, supersedes, between] {
        assert!(!left.contains(&format!("edge:{edge}")), "{after}");
    }
}

/// A row that is not committed carries its state (migration 417). Of parallel
/// rows of one fact, a committed one names the relation.
#[sqlx::test(migrations = "../../migrations")]
async fn a_row_that_is_not_committed_carries_its_state(pool: PgPool) {
    async fn stage(pool: &PgPool, source: Uuid, target: Uuid) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                                candidate_state) \
             VALUES ($1, 'claim', $2, 'claim', 'derived_from', 'candidate') RETURNING id",
        )
        .bind(source)
        .bind(target)
        .fetch_one(pool)
        .await
        .expect("stage an edge")
    }
    let viewer = fixture::public_viewer(&pool).await;
    let agent = insert_agent(&pool).await;
    let root = insert_claim(&pool, agent, "a live conclusion").await;
    let live = insert_claim(&pool, agent, "a live premise").await;
    let waiting: Uuid = sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, candidate_state) \
         VALUES ('a waiting premise', sha256('a waiting premise'::bytea), 0.7, $1, 'candidate') \
         RETURNING id",
    )
    .bind(agent)
    .fetch_one(&pool)
    .await
    .expect("stage a claim");
    let staged = stage(&pool, waiting, root).await;
    stage(&pool, live, root).await;
    let committed = insert_edge(&pool, live, root, "derived_from").await;
    stage(&pool, live, root).await;

    let mut conn = pool.acquire().await.expect("acquire");
    let document = export_provenance_prov_o(
        &mut conn,
        &viewer,
        root,
        Some(5),
        ProvExportLimits::default(),
        &test_base(),
    )
    .await
    .expect("export");
    let marked = |list: &str| -> std::collections::BTreeMap<String, Option<String>> {
        document[list]
            .as_array()
            .expect("a list")
            .iter()
            .filter(|n| n["@type"] != "prov:Attribution")
            .map(|n| {
                let state = n.get("candidate_state");
                (
                    n["@id"].as_str().expect("@id").to_string(),
                    state.map(|s| s.as_str().expect("a state").to_string()),
                )
            })
            .collect()
    };
    let candidate = Some("candidate".to_string());
    assert_eq!(
        marked("entities"),
        [
            (format!("claim:{root}"), None),
            (format!("claim:{live}"), None),
            (format!("claim:{waiting}"), candidate.clone()),
        ]
        .into()
    );
    assert_eq!(
        marked("relations"),
        [
            (format!("edge:{committed}"), None),
            (format!("edge:{staged}"), candidate),
        ]
        .into()
    );
}
