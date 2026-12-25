//! Which `authored` / `asserts` edges the document ingest wrote.
//!
//! # The problem
//!
//! A provenance read (the agent card's counts, a claim's `authored_by`, a
//! paper's claim list) answers "who wrote this claim" from three edge shapes:
//!
//! * `agent -authored-> paper`, the document's authors;
//! * `paper -asserts-> claim`, the claims the document states;
//! * `agent -asserts-> claim`, an author's attribution of one of them.
//!
//! An edge's SHAPE proves nothing about who wrote it. `POST /api/v1/edges`
//! accepted both `asserts` shapes from any edges:write caller, so a stranger
//! could write `paper -asserts-> X` onto a paper an agent really authored, then
//! `agent -asserts-> X`, and every reader saw the agent credited with X. A
//! write-side gate on that route closes new forgeries but not the rows it let
//! through, nor the next writer that forgets the gate. A signature does not
//! tell the paths apart either: the HTTP route and the MCP link tools sign the
//! edges they write with the same server keys the ingest uses.
//!
//! # The marker
//!
//! The ingest walk writes these three shapes with a reserved property,
//! [`INGEST_WRITTEN_PROPERTY`] = `{"tool": <the writing tool>, "by": <the
//! walk's write identity>}`, through [`create_ingest_written_edge_if_absent_conn`]
//! and nothing else. Migration 198's `edges_ingest_written_guard` makes the
//! property unforgeable for every application session:
//!
//! * an INSERT carrying the key, whatever its value, is refused (`IWE01`)
//!   unless the writing transaction declared [`INGEST_WRITTEN_SETTING`], which
//!   only this module's writer does, transaction-locally and only around its
//!   own INSERT;
//! * an UPDATE that adds or changes the key is refused the same way (keeping
//!   or dropping it is not);
//! * an UPDATE that moves an endpoint or changes the relationship of a marked
//!   edge drops the key, privileged sessions included: a re-pointed edge is no
//!   longer what the walk wrote;
//! * 198 drops the key from every row that carried it before the guard
//!   existed (it could only have been written by hand then).
//!
//! There is no privileged arm. A database login can set the setting itself, as
//! it can write any row; the guarantee is against application callers (HTTP,
//! MCP, any future edge writer), and the application layer
//! refuses the key as well ([`crate::RESERVED_EDGE_PROPERTIES`]) so a caller
//! gets a 400 rather than a database error.
//!
//! # One marked row per ingest principal
//!
//! A paper row is shared by DOI, so several principals can ingest the same
//! document, and two of their ingests can state the same fact (both name an
//! author; both documents assert a claim). A single deduplicated row would
//! name only its FIRST writer, and a reader tying one ingest's edges together
//! would find no authorship (or no paper assertion) for the second ingest.
//! So the writer keeps ONE ROW OF THE FACT PER PRINCIPAL: it deduplicates only
//! onto a row the same principal marked
//! ([`EdgeRepository::create_if_absent_for_ingest_principal_signed_conn`]),
//! and every row names exactly one principal, the one whose ingest wrote it
//! and whose key signed it. "Every principal whose ingest wrote this fact" is
//! the set of marked rows of the fact.
//!
//! Two kinds of row still stop the write, as one shared row did: a RETRACTED
//! row of the fact, whoever wrote it (a retraction withholds the fact from
//! every later ingest), and an UNMARKED row (see below).
//!
//! # What the marker proves, and what it does not
//!
//! It proves the ingest CODE PATH wrote the edge, and which principal ran that
//! ingest (`by`). It does not prove the document is genuine, nor that two
//! marked edges come from the same ingest: any caller with ingest scope can
//! ingest a document under an existing DOI and so add marked
//! `paper -asserts-> claim` and `agent -asserts-> claim` edges to a paper
//! another ingest wrote.
//!
//! So there are two predicates, and a read uses the one its question needs:
//!
//! * [`ingest_written_edge_sql`]: this one edge was written by an ingest;
//! * [`same_ingest_sql`]: two marked edges were written by ingests of the SAME
//!   principal: a principal present on both (each row names exactly one, so
//!   this is equality of `by`). Every read that COMBINES edges into one fact
//!   (an author's paper asserts a claim the author is credited with; a
//!   paper's author list next to that paper's claims) must require it between
//!   every pair it combines, or one ingester's real authorship backs
//!   another's graft. Because every principal keeps its own rows, filtering a
//!   fact's rows by one principal (`by` = the creating ingest's principal)
//!   finds exactly what that principal's ingests said, never less.
//!
//! What remains, by design of a caller-driven ingest: a principal can still
//! ingest a fabricated document of its own, naming any name, and every edge of
//! that ingest is consistently marked by it. The same holds for a document
//! under an existing DOI: an ingest that names a paper's existing author
//! credits that author with ITS claims, by its own word. The marker names that
//! principal (`by`); it does not vouch for it.
//!
//! # What it does not cover
//!
//! * Edges written before the marker existed carry none, and the walk's
//!   create-if-absent never upgrades an existing row: legacy rows read as
//!   unproven until an operator backfills them.
//! * An existing UNMARKED row on the same `(source, target, relationship)`
//!   stops the walk writing a marked one (the walk dedups onto it), so a
//!   writer that writes first, unmarked, can withhold credit; so can a
//!   retraction of any principal's row of the fact.
//! * Readers that do not deduplicate see one edge per principal: a paper's
//!   author list and claim list must count each author and claim once.
//! * The document ingest's record of each claim it asserted
//!   (`paper -ingested_claim-> claim`, [`crate::ClaimIngestRepository`]) is
//!   marked too, by its own writer: one record per (paper, claim, ingester),
//!   so it cannot go through the create-if-absent writer here. The
//!   supersede, dedup and merge cascades never re-point a marked edge (it
//!   stays on the row the ingest created or found); any other re-point drops
//!   the key, so the moved edge no longer counts.
//! * The operator's author replacement (`agent -author_replacement-> paper`,
//!   [`record_author_replacement_signed_conn`]) is marked too, by its own
//!   writer: one record per replacement, never deduplicated.
//! * The workflow executor's `agent -asserts-> claim` attributions are not
//!   ingest-written edges: they name authors with no document behind them and
//!   carry no countersign state.

use crate::errors::DbError;
use crate::repos::edge::{EdgeRepository, EdgeRow};
use crate::repos::EdgeSigningKey;
use uuid::Uuid;

/// The reserved edge property the document ingest writes on the edges it
/// authors; its value is the writing tool's name.
pub const INGEST_WRITTEN_PROPERTY: &str = "ingest_written";

/// The member of the [`INGEST_WRITTEN_PROPERTY`] object naming the principal
/// whose ingest wrote the edge (the walk's write identity, a uuid string).
pub const INGEST_WRITTEN_BY_FIELD: &str = "by";

/// Members of the [`INGEST_WRITTEN_PROPERTY`] object on an author's
/// `agent -authored-> paper` edge: the ingest's record of WHICH author the
/// node it created is ([`AuthorRecord`]). Inside the marker, so migration
/// 198's guard covers them: no application session can add or change one.
pub const AUTHOR_ORCID_FIELD: &str = "author_orcid";
/// The spelling an ORCID-matched author was ingested under (see
/// [`AUTHOR_ORCID_FIELD`]).
pub const AUTHOR_SPELLING_FIELD: &str = "author_spelling";
/// The normalised name of an author known by name only (see
/// [`AUTHOR_ORCID_FIELD`]).
pub const AUTHOR_NAME_FIELD: &str = "author_name";
/// Every member of the marker that says who the author is. The disclosure
/// projection withholds exactly these
/// (`crate::AgentDisclosureRepository::redact_authored_edges`), so a new
/// `AUTHOR_*_FIELD` belongs here too; a unit test in this module refuses one
/// that is missing.
pub const AUTHOR_RECORD_FIELDS: [&str; 3] =
    [AUTHOR_ORCID_FIELD, AUTHOR_SPELLING_FIELD, AUTHOR_NAME_FIELD];

/// Who the document ingest recorded an author node to be, on the `authored`
/// edge it writes from that node. Written only for a node the ingest itself
/// created (`crate::IngestAuthorRepository` reads it back).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorRecord {
    /// Matched on this canonical ORCID, spelled `spelling` in this document.
    Orcid { orcid: String, spelling: String },
    /// Known by this normalised name only.
    Name { name: String },
}

impl AuthorRecord {
    fn fields(&self) -> Vec<(&'static str, &str)> {
        match self {
            Self::Orcid { orcid, spelling } => vec![
                (AUTHOR_ORCID_FIELD, orcid),
                (AUTHOR_SPELLING_FIELD, spelling),
            ],
            Self::Name { name } => vec![(AUTHOR_NAME_FIELD, name)],
        }
    }
}

/// The transaction-local setting a writer declares to write
/// [`INGEST_WRITTEN_PROPERTY`]. Migration 198's guard reads it.
pub const INGEST_WRITTEN_SETTING: &str = "epigraph.ingest_written_edge";

/// The transaction-local setting this module's writer
/// ([`create_ingest_written_edge_if_absent_conn`]) declares (`on`) beside
/// [`INGEST_WRITTEN_SETTING`] when it writes an author's
/// `agent -authored-> paper` edge, and clears again. Migration 399's
/// `edges_reserved_act_keys_guard` refuses (`REK03`) an INSERT carrying the
/// authorship's [`crate::AUTHORED_INGESTED_BY_KEY`] (who named a pending
/// author) or [`crate::AUTHORED_REPLACES_KEY`] (which name-derived author a
/// replacement removed), or an UPDATE that adds one or changes its value,
/// unless it is declared. Declared for that shape only, so a key smuggled
/// into the walk's other marked edges is refused. No privileged arm; a
/// database login can set it itself (`crate::RESERVED_EDGE_PROPERTIES`).
pub const INGEST_AUTHORSHIP_SETTING: &str = "epigraph.ingest_authorship_edge";

/// The ingest-written shape [`INGEST_AUTHORSHIP_SETTING`] is declared for.
const INGEST_AUTHORSHIP_SHAPE: (&str, &str, &str) = ("agent", "authored", "paper");

/// `agent -author_replacement-> paper`: the operator's author replacement,
/// recorded on an edge of its own (backlog 4b7c8b12). The source is the
/// REPLACING agent and [`crate::AUTHORED_REPLACES_KEY`] names the one it
/// replaced, as on the replacing author's own `authored` edge.
///
/// Written only when that `authored` edge could not carry the key: the
/// replacing agent already had one on the paper, so the walk deduplicated onto
/// it, and its properties are under its signature, so they cannot be edited
/// afterwards. It is no authorship: every reader of authors reads `authored`,
/// and the two replacement readers (`crate::PaperRepository`) count this
/// record only while the same ingest's `authored` edge of the replacing agent
/// is in force.
pub const AUTHOR_REPLACEMENT_RELATIONSHIP: &str = "author_replacement";

/// The refusal for an application edge write whose `properties` carry
/// [`INGEST_WRITTEN_PROPERTY`].
pub const INGEST_WRITTEN_KEY_RESERVED: &str =
    "properties.ingest_written is reserved for the edges the document ingest writes \
     (ingest_document, ingest_document_spine); nothing was written";

/// The `(source_type, relationship, target_type)` shapes the walk marks.
pub const INGEST_WRITTEN_SHAPES: &[(&str, &str, &str)] = &[
    ("agent", "authored", "paper"),
    ("paper", "asserts", "claim"),
    ("agent", "asserts", "claim"),
];

/// The reserved edge-label prefix (migration 208): every label starting with
/// it is written only under [`INGEST_WRITTEN_SETTING`], like the property.
pub const RESERVED_EDGE_LABEL_PREFIX: &str = "epigraph:";

/// The label a BACKFILLED legacy ingest edge carries in place of
/// [`INGEST_WRITTEN_PROPERTY`] (migration 208): the backfill cannot edit
/// `properties` on a signed row without the row reading "changed since it
/// was signed" (the edge attestation covers `properties`, not `labels`).
/// The sentinel the marker predicate tests (the GIN index on `labels` serves
/// `labels @> ARRAY[..]`).
pub const INGEST_WRITTEN_LABEL: &str = "epigraph:ingest_written";

/// The prefix of the label naming a backfilled edge's principal:
/// `epigraph:ingest_written_by:<uuid>`, the label form of the marker's `by`.
pub const INGEST_WRITTEN_BY_LABEL_PREFIX: &str = "epigraph:ingest_written_by:";

/// The label form of the marker for a backfilled edge written by `by`.
#[must_use]
pub fn ingest_written_labels(by: Uuid) -> [String; 2] {
    [
        INGEST_WRITTEN_LABEL.to_string(),
        format!("{INGEST_WRITTEN_BY_LABEL_PREFIX}{by}"),
    ]
}

/// SQL: true when the edge aliased `alias` was written by the document
/// ingest: it carries [`INGEST_WRITTEN_PROPERTY`] (written by the walk) or
/// [`INGEST_WRITTEN_LABEL`] (stamped by the legacy backfill). The single
/// trust predicate for provenance reads; see the module docs. The guard
/// refuses both forms to every undeclared writer, so anything this accepts
/// was written under the walk's or the backfill's declaration.
#[must_use]
pub fn ingest_written_edge_sql(alias: &str) -> String {
    format!(
        "(({alias}.properties ->> '{INGEST_WRITTEN_PROPERTY}') IS NOT NULL \
          OR {alias}.labels @> ARRAY['{INGEST_WRITTEN_LABEL}']::text[])"
    )
}

/// SQL: the principal whose ingest wrote the edge aliased `alias`, as text:
/// the property marker's `by`, else the backfill label's; NULL for an
/// unmarked edge (or a marker without one).
#[must_use]
pub fn ingest_written_by_sql(alias: &str) -> String {
    let n = INGEST_WRITTEN_BY_LABEL_PREFIX.len() + 1;
    format!(
        "COALESCE({alias}.properties -> '{INGEST_WRITTEN_PROPERTY}' ->> '{INGEST_WRITTEN_BY_FIELD}', \
                  (SELECT min(substr(l, {n})) FROM unnest({alias}.labels) l \
                    WHERE l LIKE '{INGEST_WRITTEN_BY_LABEL_PREFIX}%'))"
    )
}

/// The label the countersign route adds to a pending authorship its named
/// person (or that person's live operator) CONFIRMED: prefix of
/// `epigraph:countersigned_by:<uuid>` (migration 208's definer).
pub const COUNTERSIGNED_BY_LABEL_PREFIX: &str = "epigraph:countersigned_by:";

/// The label the countersign route adds to a pending authorship its named
/// person DECLINED (the row is also retracted): prefix of
/// `epigraph:countersign_declined_by:<uuid>`.
pub const COUNTERSIGN_DECLINED_LABEL_PREFIX: &str = "epigraph:countersign_declined_by:";

/// SQL: true when the edge aliased `alias` carries a countersign decision
/// of `prefix` ([`COUNTERSIGNED_BY_LABEL_PREFIX`] or
/// [`COUNTERSIGN_DECLINED_LABEL_PREFIX`]).
#[must_use]
pub fn countersign_label_sql(alias: &str, prefix: &str) -> String {
    format!("EXISTS (SELECT 1 FROM unnest({alias}.labels) l WHERE l LIKE '{prefix}%')")
}

/// SQL: true when the existing edge aliased `alias` stops the ingest of the
/// principal bound at `by` (a placeholder, compared as text) from writing a
/// row of the same fact: that principal's own marked row in any state, or
/// any retracted row, so an ingest never brings back what was retracted. A
/// row its named person DECLINED (migration 208) is retracted but stops no
/// other principal: it was a third party's naming, withdrawn by the person
/// named, and must never keep that person's own later ingest from writing
/// its own row. Nor does a retired row with an identical copy (same
/// properties and labels) still in force: one repeat of the fact was retired
/// (`epigraph-operator retire-repeated-edges`), not the fact, and once the
/// copy is retracted too both stop. An in-force UNMARKED row stops the
/// ordinary write too, which the ingest's dedup probe adds;
/// [`record_author_replacement_signed_conn`] writes beside such a row, under
/// this condition alone.
#[must_use]
pub(crate) fn earlier_row_stops_ingest_sql(alias: &str, by: &str) -> String {
    format!(
        "(COALESCE({written_by} = {by}, false) \
          OR (NOT {in_force} AND NOT {declined} \
              AND NOT EXISTS (SELECT 1 FROM edges kept \
                               WHERE kept.source_id = {alias}.source_id \
                                 AND kept.target_id = {alias}.target_id \
                                 AND kept.relationship = {alias}.relationship \
                                 AND kept.properties = {alias}.properties \
                                 AND kept.labels = {alias}.labels \
                                 AND {kept_in_force})))",
        written_by = ingest_written_by_sql(alias),
        in_force = crate::repos::edge::EDGE_IN_FORCE.replace("e.", &format!("{alias}.")),
        kept_in_force = crate::repos::edge::EDGE_IN_FORCE.replace("e.", "kept."),
        declined = countersign_label_sql(alias, COUNTERSIGN_DECLINED_LABEL_PREFIX),
    )
}

/// SQL: true when the marked edges aliased `a` and `b` were written by
/// ingests of the same principal: a principal present on both. Each marked
/// row names exactly one principal (the writer keeps one row of a fact per
/// principal), so that is equality of `by`. Plain `=`: a missing `by` on
/// either side is NULL and never matches, so two markers without one are not
/// "the same". Every read that combines ingest-written edges into one fact
/// requires it between each pair it combines (see the module docs).
#[must_use]
pub fn same_ingest_sql(a: &str, b: &str) -> String {
    format!(
        "({} = {})",
        ingest_written_by_sql(a),
        ingest_written_by_sql(b)
    )
}

/// `properties` without [`INGEST_WRITTEN_PROPERTY`]: what the walk writes on
/// an edge it does not mark, so a key smuggled in through a document's
/// extraction never reaches the guard.
#[must_use]
pub fn without_ingest_marker(properties: serde_json::Value) -> serde_json::Value {
    match properties {
        serde_json::Value::Object(mut m) => {
            m.remove(INGEST_WRITTEN_PROPERTY);
            serde_json::Value::Object(m)
        }
        other => other,
    }
}

/// The [`INGEST_WRITTEN_PROPERTY`] value an ingest by `by` through `tool`
/// writes.
#[must_use]
pub fn ingest_written_marker(tool: &str, by: Uuid) -> serde_json::Value {
    serde_json::json!({ "tool": tool, INGEST_WRITTEN_BY_FIELD: by.to_string() })
}

/// [`ingest_written_marker`] with the author `record`'s fields.
fn author_marker(tool: &str, by: Uuid, record: Option<&AuthorRecord>) -> serde_json::Value {
    let mut marker = ingest_written_marker(tool, by);
    for (field, value) in record.iter().flat_map(|r| r.fields()) {
        marker[field] = serde_json::Value::String(value.to_string());
    }
    marker
}

/// Declare [`INGEST_WRITTEN_SETTING`] on `conn`'s transaction (`on`) or clear
/// it (`off`). Only this module's writers and the document ingest's own
/// record (`ClaimIngestRepository::record_signed_conn`, the one marked edge
/// that is not deduplicated on its endpoints) call it, each around a single
/// INSERT inside a savepoint of its own.
pub(crate) async fn declare_ingest_written(
    conn: &mut sqlx::PgConnection,
    on: bool,
) -> Result<(), DbError> {
    sqlx::query("SELECT pg_catalog.set_config($1, $2, true)")
        .bind(INGEST_WRITTEN_SETTING)
        .bind(if on { "on" } else { "" })
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// [`create_ingest_written_edge_if_absent_conn`] for a document's author:
/// `agent -authored-> paper`, whose marker also carries `record`, the
/// ingest's own statement of which author the node is. `None` for an author
/// whose node the ingest did not create (an `agent_id`, or an earlier node
/// kept only because this document already lists it).
///
/// # Errors
/// As [`create_ingest_written_edge_if_absent_conn`].
#[allow(clippy::too_many_arguments)]
pub async fn create_ingest_author_edge_if_absent_conn(
    conn: &mut sqlx::PgConnection,
    key: Option<EdgeSigningKey<'_>>,
    tool: &'static str,
    by: Uuid,
    agent_id: Uuid,
    paper_id: Uuid,
    properties: Option<serde_json::Value>,
    record: Option<&AuthorRecord>,
) -> Result<(EdgeRow, bool), DbError> {
    write_ingest_edge_conn(
        conn, key, tool, by, agent_id, "agent", paper_id, "paper", "authored", properties, record,
    )
    .await
}

/// Write one ingest edge, marked [`INGEST_WRITTEN_PROPERTY`] =
/// `{"tool": tool, "by": by}` (`by`: the walk's write identity), unless `by`
/// already wrote this fact: one row of the fact PER PRINCIPAL, through
/// [`EdgeRepository::create_if_absent_for_ingest_principal_signed_conn`]. A
/// dedup hit (`by`'s own row, a retracted row, or an unmarked row of the
/// fact) returns that row and writes nothing; an in-force row another
/// principal marked does not stop the write.
///
/// Declares [`INGEST_WRITTEN_SETTING`] for this INSERT only, inside a
/// savepoint of `conn`'s transaction (a transaction of its own on a bare
/// connection), and clears it again before returning, so no other write of
/// the caller's transaction can carry the key.
///
/// # Errors
/// `DbError::InvalidData` for a shape outside [`INGEST_WRITTEN_SHAPES`];
/// otherwise as the wrapped writer.
#[allow(clippy::too_many_arguments)]
pub async fn create_ingest_written_edge_if_absent_conn(
    conn: &mut sqlx::PgConnection,
    key: Option<EdgeSigningKey<'_>>,
    tool: &'static str,
    by: Uuid,
    source_id: Uuid,
    source_type: &str,
    target_id: Uuid,
    target_type: &str,
    relationship: &str,
    properties: Option<serde_json::Value>,
) -> Result<(EdgeRow, bool), DbError> {
    write_ingest_edge_conn(
        conn,
        key,
        tool,
        by,
        source_id,
        source_type,
        target_id,
        target_type,
        relationship,
        properties,
        None,
    )
    .await
}

/// The one writer behind the two functions above.
#[allow(clippy::too_many_arguments)]
async fn write_ingest_edge_conn(
    conn: &mut sqlx::PgConnection,
    key: Option<EdgeSigningKey<'_>>,
    tool: &'static str,
    by: Uuid,
    source_id: Uuid,
    source_type: &str,
    target_id: Uuid,
    target_type: &str,
    relationship: &str,
    properties: Option<serde_json::Value>,
    record: Option<&AuthorRecord>,
) -> Result<(EdgeRow, bool), DbError> {
    use sqlx::Acquire;
    if !INGEST_WRITTEN_SHAPES
        .iter()
        .any(|(s, r, t)| *s == source_type && *r == relationship && *t == target_type)
    {
        return Err(DbError::InvalidData {
            reason: format!(
                "{source_type} -{relationship}-> {target_type} is not an ingest-written edge shape"
            ),
        });
    }
    let mut props = match properties {
        Some(serde_json::Value::Object(m)) => m,
        Some(serde_json::Value::Null) | None => serde_json::Map::new(),
        Some(other) => {
            return Err(DbError::InvalidData {
                reason: format!("ingest edge properties must be an object, got {other}"),
            })
        }
    };
    props.insert(
        INGEST_WRITTEN_PROPERTY.to_string(),
        author_marker(tool, by, record),
    );
    // An author's `authored` edge is also the authorship the ingest records
    // (its pending `ingested_by`, a replacement's `replaces_author`):
    // declared to migration 399's guard for this shape only.
    let authorship = (source_type, relationship, target_type) == INGEST_AUTHORSHIP_SHAPE;
    let mut sp = conn.begin().await?;
    sqlx::query("SELECT pg_catalog.set_config($1, 'on', true)")
        .bind(INGEST_WRITTEN_SETTING)
        .execute(&mut *sp)
        .await?;
    if authorship {
        sqlx::query("SELECT pg_catalog.set_config($1, 'on', true)")
            .bind(INGEST_AUTHORSHIP_SETTING)
            .execute(&mut *sp)
            .await?;
    }
    let out = EdgeRepository::create_if_absent_for_ingest_principal_signed_conn(
        &mut sp,
        key,
        by,
        source_id,
        source_type,
        target_id,
        target_type,
        relationship,
        Some(serde_json::Value::Object(props)),
    )
    .await?;
    if authorship {
        sqlx::query("SELECT pg_catalog.set_config($1, '', true)")
            .bind(INGEST_AUTHORSHIP_SETTING)
            .execute(&mut *sp)
            .await?;
    }
    sqlx::query("SELECT pg_catalog.set_config($1, '', true)")
        .bind(INGEST_WRITTEN_SETTING)
        .execute(&mut *sp)
        .await?;
    sp.commit().await?;
    Ok(out)
}

/// Record that `by`'s ingest through `tool` replaced `replaced` by
/// `replacing` as an author of `paper_id`, on a signed, marked
/// [`AUTHOR_REPLACEMENT_RELATIONSHIP`] edge of its own. Returns its id.
///
/// Never deduplicated: the caller writes it only in the transaction whose
/// retraction really retracted `replaced` from the paper, so each record is
/// one replacement, and a later one (the replaced author restored, then
/// replaced again) needs a record written at or after that retraction
/// (`crate::PaperRepository::recorded_author_replacements_conn`).
///
/// When the `authored` row the walk deduplicated onto is one no ingest marked
/// (written before the marker existed), a separate record would never count:
/// the readers count it beside `by`'s own marked row only, and list no
/// unmarked author. The replacement is then written as `by`'s own marked
/// `authored` row (`authored`, that row's properties, which carry the key, and
/// `record`, as [`create_ingest_author_edge_if_absent_conn`] writes it), beside the unmarked one, which is left as it is. Not when an earlier row
/// stops `by`'s ingest ([`earlier_row_stops_ingest_sql`]: `by`'s own row
/// declined or retracted, or anyone's row retracted): that authorship is
/// never written again, and the separate record is written, which counts for
/// no reader while `by` has no `authored` row in force.
///
/// Declares [`INGEST_WRITTEN_SETTING`] and [`INGEST_AUTHORSHIP_SETTING`] for
/// this INSERT only, inside a savepoint of its own, and clears both.
///
/// # Errors
/// As [`EdgeRepository::create_signed_conn`].
#[allow(clippy::too_many_arguments)]
pub async fn record_author_replacement_signed_conn(
    conn: &mut sqlx::PgConnection,
    key: Option<EdgeSigningKey<'_>>,
    tool: &'static str,
    by: Uuid,
    paper_id: Uuid,
    replacing: Uuid,
    replaced: Uuid,
    authored: serde_json::Value,
    record: Option<&AuthorRecord>,
) -> Result<Uuid, DbError> {
    use sqlx::Acquire;
    let mut sp = conn.begin().await?;
    let only_unmarked: bool = sqlx::query_scalar(&format!(
        "-- VISIBILITY-EXEMPT: dedup probe inside a WRITE path (is an in-force \
         unmarked row of this authorship there, and no earlier row that stops \
         this ingest); it decides which row is written and is not returned.\n\
         SELECT COALESCE(bool_or({in_force} AND NOT {marked}), false) \
                AND NOT COALESCE(bool_or({stops}), false) \
           FROM edges e \
          WHERE e.source_id = $1 AND e.target_id = $2 AND e.relationship = ANY($4)",
        marked = ingest_written_edge_sql("e"),
        stops = earlier_row_stops_ingest_sql("e", "$3"),
        in_force = crate::repos::edge::EDGE_IN_FORCE,
    ))
    .bind(replacing)
    .bind(paper_id)
    .bind(by.to_string())
    .bind(epigraph_core::edge::relationships::relationship_spellings(
        "authored",
    ))
    .fetch_one(&mut *sp)
    .await?;
    let (relationship, mut props) = match authored {
        serde_json::Value::Object(m) if only_unmarked => ("authored", m),
        _ => (AUTHOR_REPLACEMENT_RELATIONSHIP, serde_json::Map::new()),
    };
    props.insert(
        crate::AUTHORED_REPLACES_KEY.to_string(),
        serde_json::Value::String(replaced.to_string()),
    );
    // Which author the ingest recorded the node to be belongs to an authorship
    // only, as on the ordinary `authored` row this one stands in for.
    let record = record.filter(|_| relationship == "authored");
    props.insert(
        INGEST_WRITTEN_PROPERTY.to_string(),
        author_marker(tool, by, record),
    );
    declare_ingest_written(&mut sp, true).await?;
    declare_ingest_authorship(&mut sp, true).await?;
    let id = EdgeRepository::create_signed_conn(
        &mut sp,
        key,
        replacing,
        "agent",
        paper_id,
        "paper",
        relationship,
        Some(serde_json::Value::Object(props)),
        None,
        None,
    )
    .await?;
    declare_ingest_authorship(&mut sp, false).await?;
    declare_ingest_written(&mut sp, false).await?;
    sp.commit().await?;
    Ok(id)
}

/// Declare [`INGEST_AUTHORSHIP_SETTING`] on `conn`'s transaction (`on`) or
/// clear it, around [`record_author_replacement_signed_conn`]'s one INSERT.
async fn declare_ingest_authorship(conn: &mut sqlx::PgConnection, on: bool) -> Result<(), DbError> {
    sqlx::query("SELECT pg_catalog.set_config($1, $2, true)")
        .bind(INGEST_AUTHORSHIP_SETTING)
        .bind(if on { "on" } else { "" })
        .execute(&mut *conn)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`AUTHOR_RECORD_FIELDS`] is what the disclosure projection withholds:
    /// a field declared here, or written by an [`AuthorRecord`], that is not
    /// in it fails this test.
    #[test]
    fn every_author_field_is_a_record_field() {
        let declared: Vec<&str> = include_str!("ingest_written.rs")
            .lines()
            .filter_map(|l| l.strip_prefix("pub const AUTHOR_"))
            .filter_map(|l| l.split_once("_FIELD: &str = \""))
            .map(|(_, value)| value.trim_end_matches("\";"))
            .collect();
        assert_eq!(declared, AUTHOR_RECORD_FIELDS);

        let (orcid, spelling, name) = ("o".to_string(), "s".to_string(), "n".to_string());
        for record in [
            AuthorRecord::Orcid { orcid, spelling },
            AuthorRecord::Name { name },
        ] {
            for (field, _) in record.fields() {
                assert!(AUTHOR_RECORD_FIELDS.contains(&field), "{field}");
            }
        }
    }

    #[test]
    fn the_predicate_reads_the_reserved_key() {
        let s = ingest_written_edge_sql("e2");
        assert!(
            s.contains("(e2.properties ->> 'ingest_written') IS NOT NULL"),
            "{s}"
        );
        assert!(
            s.contains("e2.labels @> ARRAY['epigraph:ingest_written']::text[]"),
            "{s}"
        );
    }

    #[test]
    fn the_chain_predicate_compares_the_writing_principal() {
        let s = same_ingest_sql("pa", "ea");
        assert!(
            s.contains("pa.properties -> 'ingest_written' ->> 'by'"),
            "{s}"
        );
        assert!(
            s.contains("ea.properties -> 'ingest_written' ->> 'by'"),
            "{s}"
        );
        assert!(
            s.contains("unnest(pa.labels)") && s.contains("unnest(ea.labels)"),
            "{s}"
        );
    }

    #[test]
    fn the_backfill_labels_are_reserved_and_name_the_principal() {
        let by = Uuid::nil();
        let [sentinel, named] = ingest_written_labels(by);
        assert_eq!(sentinel, INGEST_WRITTEN_LABEL);
        assert!(named.starts_with(INGEST_WRITTEN_BY_LABEL_PREFIX));
        assert!(named.ends_with(&by.to_string()));
        for l in [
            INGEST_WRITTEN_LABEL,
            INGEST_WRITTEN_BY_LABEL_PREFIX,
            COUNTERSIGNED_BY_LABEL_PREFIX,
            COUNTERSIGN_DECLINED_LABEL_PREFIX,
        ] {
            assert!(l.starts_with(RESERVED_EDGE_LABEL_PREFIX), "{l}");
        }
    }

    #[test]
    fn an_unmarked_write_drops_a_smuggled_key() {
        let v = serde_json::json!({"ingest_written": "x", "role": "author"});
        assert_eq!(
            without_ingest_marker(v),
            serde_json::json!({"role": "author"})
        );
        assert_eq!(
            without_ingest_marker(serde_json::json!([1])),
            serde_json::json!([1])
        );
    }
}
