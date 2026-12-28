//! Which rows move with a claim, read from the database rather than assumed.
//!
//! # The derived-table list is parsed from the live trigger
//!
//! `epigraph_propagate_tenancy` (migrations 070, 072) is the `claims` AFTER
//! UPDATE trigger that copies a claim's `(owner_group_id, visibility)` onto
//! every row derived from it. Its body carries the list as a literal,
//! `derived text[] := ARRAY[...]`, plus one further arm: `edges` (the MEET of
//! both endpoints). [`propagated_tables`] parses that literal out of `pg_proc` at run
//! time, so the set this tool snapshots, records and verifies is the set the
//! trigger actually cascades to on the database it is pointed at. A table the
//! trigger gains that this module cannot attribute is a REFUSAL, not a silent
//! omission: see [`WRITER_COLUMNS`]. (Its harvester arm, a fragment reached
//! through its provenance link, went with the harvester tables in migration
//! 354; on a database below 354 the provenance table is still in `derived[]`,
//! has no entry here, and the tool refuses.)
//!
//! # Primary keys are read too
//!
//! Three of the derived tables have composite keys (`claim_frames`,
//! `claim_cluster_membership`, `claim_neighborhood_membership`), so a row is identified by its `pg_constraint`
//! primary key, never by an assumed `id` column. Every key column is required
//! to be `uuid`, which every one is today; anything else is refused.

use anyhow::{anyhow, bail, Context};
use serde_json::{json, Map, Value};
use sqlx::{PgConnection, Row};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

/// The column naming the agent that wrote a row, per table the trigger's
/// `derived[]` array may name. `None` means the table records no writer: its
/// rows are projections computed from the claim (beliefs, clusters, extracted
/// triples and mentions, frame assignments), and they are attributed to the
/// claim — they FOLLOW it in both `--derived` modes. That rule is printed in
/// every run's output.
///
/// This is a closed list on purpose. If `epigraph_propagate_tenancy` names a
/// table that is not here, [`propagated_tables`] refuses to run, and
/// `tests/operator_reown.rs::every_propagated_table_has_a_writer_rule` fails in
/// CI, so a migration that extends the cascade must decide the new table's
/// attribution here in the same change.
pub const WRITER_COLUMNS: &[(&str, Option<&str>)] = &[
    ("triples", None),
    ("entity_mentions", None),
    ("claim_versions", Some("created_by")),
    ("mass_functions", Some("source_agent_id")),
    ("ds_combined_beliefs", None),
    ("ds_bayesian_divergence", None),
    ("claim_frames", None),
    ("evidence", Some("signer_id")),
    ("challenges", Some("challenger_id")),
    ("reasoning_traces", None),
    ("experiment_triples", None),
    ("experiment_entity_mentions", None),
    ("claim_clusters", None),
    ("claim_cluster_membership", None),
    ("claim_neighborhood_membership", None),
    ("claim_signature_revocations", Some("revoked_by")),
    ("claim_embeddings", None),
];

/// The ORIGIN author of the claim whose id is the SQL expression `$id`: the
/// author of its supersede chain's root (ownership P3, backlog 3d02368f).
///
/// Since P3 a supersede successor is credited to the agent that WROTE it, so
/// its `claims.agent_id` no longer says whose legacy claim it restates. The
/// operator CLI selects claims for maintenance moves (re-own, hide, seed
/// re-own, keep-writer) by whose claim it is, and credit must never select a
/// claim for such a move, so these verbs key on this instead: starting at
/// the claim, step to its `supersedes` predecessor while the CURRENT claim
/// carries a supersede act's `AUTHORED` edge (the reserved
/// `supersede_act` marker, which migration 399 lets only the act write), and
/// take the last claim's `agent_id`. A claim with no act edge (an ordinary
/// claim, an `evolve_step` successor, which was writer-authored before P3)
/// is its own origin, so every pre-P3 selection is unchanged: a pre-P3
/// successor, which carries an act edge, inherited its predecessor's author,
/// and walking it back reaches that same author.
macro_rules! origin_author_of {
    ($id:literal) => {
        concat!(
            "(WITH RECURSIVE ch(id, agent_id, supersedes, step) AS (",
            "SELECT k.id, k.agent_id, k.supersedes, 0 FROM claims k WHERE k.id = ",
            $id,
            " UNION ALL SELECT p.id, p.agent_id, p.supersedes, ch.step + 1 FROM ch ",
            "JOIN claims p ON p.id = ch.supersedes WHERE ch.step < 10000 AND EXISTS (",
            "SELECT 1 FROM edges x WHERE x.relationship = 'AUTHORED' ",
            "AND x.source_type = 'agent' AND x.target_type = 'claim' ",
            "AND x.target_id = ch.id AND x.properties ? 'supersede_act')) ",
            "SELECT ch.agent_id FROM ch ORDER BY ch.step DESC LIMIT 1)"
        )
    };
}
pub(crate) use origin_author_of;

/// [`origin_author_of!`] over an id expression known only at run time (the
/// `epigraph-tenancy-backfill` claims arm, a separate binary that cannot
/// reach the crate-private macro). The same SQL, with `id_expr` in the
/// macro's `$id` position.
#[must_use]
pub fn origin_author_sql(id_expr: &str) -> String {
    origin_author_of!("{id}").replace("{id}", id_expr)
}

/// The writer of an edge (alias `e`), as this tool's `--derived keep-writer`
/// mode, its spill report and `restrict-claims` read one: the ORIGIN author
/// (`origin_author_of`) of the edge's SOURCE claim; NULL when the source is
/// not a claim (the row is then unattributed and follows the claim).
///
/// Not `edges.signer_id` (ruling R-49): that is the agent whose key ATTESTED
/// the edge. Every edge an MCP server or the API writes is attested by that
/// server's own signer agent, whoever asserted it, and on legacy rows
/// `signer_id` is, where set, a BULK ATTESTATION key, so it attributes
/// nothing. Since migration 120 the author record is `edges.writer_group_id`
/// (a group, set from the writing session), and a re-own never rewrites a
/// public edge, so this reading no longer decides where any edge lands.
pub const EDGE_WRITER_SQL: &str = concat!(
    "CASE WHEN e.source_type = 'claim' THEN ",
    origin_author_of!("e.source_id"),
    " END"
);

/// How a table hangs off a claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `claims` itself.
    Claims,
    /// One of the trigger's `derived[]` tables: `claim_id` is the parent.
    Derived,
    /// `edges` touching the claim as source or target.
    Edges,
}

/// One table the re-own touches.
#[derive(Clone, Debug)]
pub struct TableSpec {
    /// Table name, validated as a plain identifier and present in the closed
    /// lists above, so it is safe to splice into SQL.
    pub name: String,
    /// Primary-key columns, in `pg_constraint.conkey` order. All `uuid`.
    pub pk: Vec<String>,
    /// The writer column, if the table has one.
    pub writer: Option<String>,
    /// How rows are reached from a claim.
    pub kind: Kind,
    /// The table carries migration 114's `writer_owned` flag. Read from the
    /// catalog, never assumed.
    pub writer_owned: bool,
}

impl TableSpec {
    /// `t.<pk>::text`, or the comma-joined key columns for a composite key.
    /// UUIDs contain no commas, so the join is unambiguous.
    #[must_use]
    pub fn pk_expr(&self, alias: &str) -> String {
        if self.pk.len() == 1 {
            format!("{alias}.\"{}\"::text", self.pk[0])
        } else {
            let cols: Vec<String> = self
                .pk
                .iter()
                .map(|c| format!("{alias}.\"{c}\"::text"))
                .collect();
            format!("concat_ws(',', {})", cols.join(", "))
        }
    }

    /// The manifest's `id` for a canonical key: the bare string for a
    /// single-column key, an object of column → value for a composite one.
    #[must_use]
    pub fn id_json(&self, pk: &str) -> Value {
        if self.pk.len() == 1 {
            Value::String(pk.to_string())
        } else {
            let mut m = Map::new();
            for (c, v) in self.pk.iter().zip(pk.split(',')) {
                m.insert(c.clone(), Value::String(v.to_string()));
            }
            Value::Object(m)
        }
    }

    /// Inverse of [`Self::id_json`].
    ///
    /// # Errors
    /// The value's shape does not match this table's key.
    pub fn pk_from_json(&self, id: &Value) -> anyhow::Result<String> {
        match id {
            Value::String(s) if self.pk.len() == 1 => Ok(s.clone()),
            Value::Object(m) if self.pk.len() > 1 => {
                let mut parts = Vec::with_capacity(self.pk.len());
                for c in &self.pk {
                    let v = m
                        .get(c)
                        .and_then(Value::as_str)
                        .ok_or_else(|| anyhow!("{}: id lacks key column {c}", self.name))?;
                    parts.push(v.to_string());
                }
                Ok(parts.join(","))
            }
            other => bail!("{}: id {other} does not match key {:?}", self.name, self.pk),
        }
    }
}

fn is_plain_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Parse the table names out of the trigger body's `derived text[] :=
/// ARRAY[...]` literal.
///
/// # Errors
/// The literal is missing, empty, or names something that is not a plain
/// identifier.
pub fn parse_derived_array(src: &str) -> anyhow::Result<Vec<String>> {
    let anchor = "derived text[] := ARRAY[";
    let start = src
        .find(anchor)
        .ok_or_else(|| anyhow!("epigraph_propagate_tenancy has no `{anchor}` literal"))?
        + anchor.len();
    let end = src[start..]
        .find(']')
        .ok_or_else(|| anyhow!("unterminated derived[] literal"))?
        + start;
    let body = &src[start..end];
    let mut out = Vec::new();
    for piece in body.split(',') {
        let t = piece.trim().trim_matches('\'');
        if t.is_empty() {
            continue;
        }
        if !is_plain_ident(t) {
            bail!("derived[] names {t:?}, which is not a plain identifier");
        }
        out.push(t.to_string());
    }
    if out.is_empty() {
        bail!("derived[] literal is empty");
    }
    Ok(out)
}

async fn pk_columns(conn: &mut PgConnection, table: &str) -> anyhow::Result<Vec<String>> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT a.attname::text, format_type(a.atttypid, a.atttypmod) \
           FROM pg_constraint k \
           CROSS JOIN LATERAL unnest(k.conkey) WITH ORDINALITY AS u(attnum, ord) \
           JOIN pg_attribute a ON a.attrelid = k.conrelid AND a.attnum = u.attnum \
          WHERE k.conrelid = to_regclass('public.' || $1) AND k.contype = 'p' \
          ORDER BY u.ord",
    )
    .bind(table)
    .fetch_all(&mut *conn)
    .await?;
    if rows.is_empty() {
        bail!("table {table} has no primary key");
    }
    for (c, ty) in &rows {
        if ty != "uuid" {
            bail!("table {table}: primary-key column {c} is {ty}, not uuid");
        }
    }
    Ok(rows.into_iter().map(|(c, _)| c).collect())
}

async fn require_columns(
    conn: &mut PgConnection,
    table: &str,
    cols: &[&str],
) -> anyhow::Result<()> {
    let have: Vec<String> = sqlx::query_scalar(
        "SELECT column_name::text FROM information_schema.columns \
          WHERE table_schema = 'public' AND table_name = $1",
    )
    .bind(table)
    .fetch_all(&mut *conn)
    .await?;
    for c in cols {
        if !have.iter().any(|h| h == c) {
            bail!("table {table} has no column {c}");
        }
    }
    Ok(())
}

pub(super) async fn has_column(
    conn: &mut PgConnection,
    table: &str,
    col: &str,
) -> anyhow::Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.columns \
          WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2)",
    )
    .bind(table)
    .bind(col)
    .fetch_one(&mut *conn)
    .await?)
}

/// Every table a claim's re-own touches: `claims`, the trigger's `derived[]`
/// tables and `edges`.
///
/// # Errors
/// The trigger function is missing; its `derived[]` names a table with no
/// entry in [`WRITER_COLUMNS`]; its edge arm is gone; or a table's shape is
/// not what this module handles.
pub async fn propagated_tables(conn: &mut PgConnection) -> anyhow::Result<Vec<TableSpec>> {
    let src: Option<String> = sqlx::query_scalar(
        "SELECT prosrc FROM pg_proc \
          WHERE oid = to_regprocedure('public.epigraph_propagate_tenancy()')",
    )
    .fetch_optional(&mut *conn)
    .await?;
    let src = src.ok_or_else(|| anyhow!("public.epigraph_propagate_tenancy() does not exist"))?;
    let derived = parse_derived_array(&src).context("reading epigraph_propagate_tenancy")?;
    if !src.contains("public.edges") {
        bail!(
            "epigraph_propagate_tenancy no longer has its public.edges arm; this tool's model of \
             the cascade is out of date, refusing"
        );
    }
    let enabled: Option<String> = sqlx::query_scalar(
        "SELECT tgenabled::text FROM pg_trigger \
          WHERE tgrelid = 'public.claims'::regclass AND tgname = 'claims_propagate_tenancy'",
    )
    .fetch_optional(&mut *conn)
    .await?;
    if enabled.as_deref() != Some("O") {
        bail!(
            "trigger claims_propagate_tenancy is absent or not enabled (tgenabled={enabled:?}); \
             a re-own without it would leave every derived row behind, refusing"
        );
    }

    let mut specs = vec![TableSpec {
        name: "claims".into(),
        pk: pk_columns(conn, "claims").await?,
        writer: None,
        kind: Kind::Claims,
        writer_owned: false,
    }];
    for t in derived {
        let Some((_, writer)) = WRITER_COLUMNS.iter().find(|(n, _)| *n == t) else {
            bail!(
                "epigraph_propagate_tenancy cascades to table {t}, which has no writer rule in \
                 epigraph_cli::operator::tables::WRITER_COLUMNS. Decide its attribution there \
                 before re-owning anything."
            );
        };
        let mut need = vec!["claim_id", "owner_group_id", "visibility"];
        if let Some(w) = writer {
            need.push(w);
        }
        require_columns(conn, &t, &need).await?;
        let writer_owned = has_column(conn, &t, "writer_owned").await?;
        specs.push(TableSpec {
            pk: pk_columns(conn, &t).await?,
            name: t,
            writer: writer.map(str::to_string),
            kind: Kind::Derived,
            writer_owned,
        });
    }
    require_columns(
        conn,
        "edges",
        &[
            "id",
            "owner_group_id",
            "visibility",
            "co_owner_group_id",
            "source_type",
            "source_id",
        ],
    )
    .await?;
    specs.push(TableSpec {
        name: "edges".into(),
        pk: pk_columns(conn, "edges").await?,
        // No writer COLUMN: `fetch_attached` reads an edge's writer through
        // `EDGE_WRITER_SQL` (its source claim's author, ruling R-49).
        writer: None,
        kind: Kind::Edges,
        writer_owned: false,
    });
    for s in &specs {
        if !is_plain_ident(&s.name) {
            bail!("refusing table name {:?}", s.name);
        }
    }
    Ok(specs)
}

/// `(owner_group_id, visibility, co_owner_group_id)` of one row.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Tenancy {
    pub owner: Uuid,
    pub visibility: String,
    /// `edges` only; `None` everywhere else.
    pub co_owner: Option<Uuid>,
}

/// A row reached from a claim, with the facts the re-own decides on.
#[derive(Clone, Debug)]
pub struct Attached {
    pub table: String,
    /// Canonical key text (see [`TableSpec::pk_expr`]).
    pub pk: String,
    /// The claim this row was reached through (the lowest such id when several).
    pub claim: Uuid,
    /// EVERY claim in the queried set this row hangs off. An edge between two
    /// queried claims hangs off each of them, and a non-public row must hold
    /// every one.
    pub claims: BTreeSet<Uuid>,
    pub tenancy: Tenancy,
    /// The writer column's value, when the table has one.
    pub writer: Option<Uuid>,
    /// Edges only: both endpoints resolve `public` under
    /// `epigraph_node_tenancy`, the function the trigger computes the meet with.
    pub endpoints_public: Option<bool>,
    /// Edges: the OTHER claims (outside the queried set) the row also hangs
    /// off — the edge's other claim endpoint.
    pub neighbours: BTreeSet<Uuid>,
    /// Migration 114's `writer_owned`, on a table that carries it; `None`
    /// elsewhere. Read by `restrict-claims` (a narrowing clears it) and by the
    /// re-own (a public-to-public move leaves the row on its writer's group).
    pub writer_owned: Option<bool>,
    /// Evidence only: `evidence_type`, `labels` and the first 80 characters of
    /// `raw_content`, for the hide selectors and their preview.
    pub evidence_type: Option<String>,
    pub labels: Vec<String>,
    pub preview: Option<String>,
}

/// The `derived[]` tables a scheduled clustering run writes: one row per
/// current claim and run, computed from the graph and never edited, which the
/// retention sweep deletes with its run.
///
/// Such rows come and go between an act and its reversal without anyone
/// touching the claim. So a reversal lets one its manifest does not name
/// follow the claim back ([`follows_its_claim`]), and does not miss one the
/// manifest names that the sweep has deleted. `claim_clusters` is not one of
/// them: its rows carry no run in their key and no scheduled job writes them.
pub const CLUSTERING_TABLES: &[&str] =
    &["claim_cluster_membership", "claim_neighborhood_membership"];

/// Whether `table` is one of [`CLUSTERING_TABLES`].
#[must_use]
pub fn is_clustering_table(table: &str) -> bool {
    CLUSTERING_TABLES.contains(&table)
}

/// Whether a row no manifest names may follow its claim in a reversal: a
/// clustering row that stands exactly where its claim (`owner`, `visibility`)
/// stands now, as the insert trigger stamps it. One on any other tuple was put
/// there by something else, and the caller holds it like every other
/// unrecorded row.
#[must_use]
pub fn follows_its_claim(row: &Attached, claim: (Uuid, &str)) -> bool {
    is_clustering_table(&row.table) && stands_with_its_claim(row, claim)
}

/// Whether `row` stands exactly where its claim (`owner`, `visibility`) stands
/// now.
#[must_use]
pub fn stands_with_its_claim(row: &Attached, (owner, visibility): (Uuid, &str)) -> bool {
    row.tenancy.owner == owner && row.tenancy.visibility == visibility
}

/// The rows of a reversal's claims that belief wrote ([`belief_rows`]).
#[derive(Debug, Default)]
pub struct BeliefRows {
    /// Those no manifest names and a recompute writes anew: they may go back with
    /// their claim.
    pub refolded: BTreeSet<RowKey>,
    /// Those that hold a community's own masses (`strategy_used = 'override'`),
    /// with the community. Such a row is no fold of what the claim holds, so it is
    /// held like every other row nobody recorded.
    overrides: BTreeMap<RowKey, Uuid>,
    /// Those the manifest does record and whose community set its masses since the
    /// act: the store keeps the row, so its key says nothing of that.
    set_since: BTreeMap<RowKey, Uuid>,
}

impl BeliefRows {
    /// Why the recorded `row` may not go back, if it may not: it holds masses a
    /// community set for the readers the claim has had since the act.
    #[must_use]
    pub fn set_since(&self, row: &RowKey) -> Option<String> {
        self.set_since.get(row).map(|community| {
            format!(
                "{} {} was recorded, and has been set since the run; not reversing{}",
                row.0,
                row.1,
                masses_of(*community)
            )
        })
    }

    /// What the refusal of an unrecorded row says besides: of an override, whose
    /// it is and what to do about it.
    #[must_use]
    pub fn note(&self, row: &RowKey) -> String {
        (self.overrides.get(row)).map_or_else(String::new, |community| masses_of(*community))
    }
}

fn masses_of(community: Uuid) -> String {
    format!(
        " (it holds the masses community {community} set for this frame, no fold of the claim's \
         evidence; to reverse, delete this row first: the next submission in that community \
         stores it again, for the claim's readers then)"
    )
}

/// Of the `attached` rows that are not `recorded`, those a belief recompute
/// writes anew under another key, from what the claim holds anyway: a stored
/// scoped fold, and the BBA of an edge that IS recorded. A move of claims
/// refolds them itself (`epigraph_engine::visibility_act`, "The operator
/// commands"), and so does its replay. A reversal lets one that stands with its
/// claim ([`stands_with_its_claim`]) go back with it, then refolds it for the
/// readers the claim has again. Evidence filed since is none of them, and neither
/// is a community's mass override, which is listed apart. So is a recorded row
/// whose community has set its masses since `ran_after`, the database's time of
/// the act: an override stored before and not touched since goes back.
///
/// # Errors
/// A failed query.
pub async fn belief_rows(
    conn: &mut PgConnection,
    attached: &Snapshot,
    recorded: impl Fn(&RowKey) -> bool,
    ran_after: chrono::DateTime<chrono::Utc>,
) -> anyhow::Result<BeliefRows> {
    let ids_in = |table: &str, in_manifest: bool| -> Vec<Uuid> {
        (attached
            .keys()
            .filter(|k| k.0 == table && recorded(k) == in_manifest))
        .filter_map(|k| Uuid::parse_str(&k.1).ok())
        .collect()
    };
    let mut found = BeliefRows::default();
    let known = ids_in("ds_combined_beliefs", true);
    if !known.is_empty() {
        let rows: Vec<(Uuid, Option<Uuid>)> = sqlx::query_as(
            "SELECT id, scope_id FROM ds_combined_beliefs \
              WHERE id = ANY($1) AND strategy_used = 'override' AND computed_at >= $2",
        )
        .bind(&known)
        .bind(ran_after)
        .fetch_all(&mut *conn)
        .await?;
        found.set_since.extend(rows.into_iter().map(|(id, scope)| {
            let key = ("ds_combined_beliefs".to_string(), id.to_string());
            (key, scope.unwrap_or_default())
        }));
    }
    let stored = ids_in("ds_combined_beliefs", false);
    if !stored.is_empty() {
        // As every reader of the column does it, NULL is a fold.
        let rows: Vec<(Uuid, bool, Option<Uuid>)> = sqlx::query_as(
            "SELECT id, COALESCE(strategy_used, '') = 'override', scope_id \
               FROM ds_combined_beliefs WHERE id = ANY($1)",
        )
        .bind(&stored)
        .fetch_all(&mut *conn)
        .await?;
        for (id, is_override, scope) in rows {
            let key = ("ds_combined_beliefs".to_string(), id.to_string());
            if is_override {
                found.overrides.insert(key, scope.unwrap_or_default());
            } else {
                found.refolded.insert(key);
            }
        }
    }
    let bbas = ids_in("mass_functions", false);
    if bbas.is_empty() {
        return Ok(found);
    }
    let of_edges: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT id, slot_id FROM mass_functions \
          WHERE id = ANY($1) AND slot_kind = 'edge' AND slot_id IS NOT NULL",
    )
    .bind(&bbas)
    .fetch_all(&mut *conn)
    .await?;
    found.refolded.extend(
        (of_edges.into_iter())
            .filter(|(_, edge)| recorded(&("edges".to_string(), edge.to_string())))
            .map(|(id, _)| ("mass_functions".to_string(), id.to_string())),
    );
    Ok(found)
}

/// Map key: `(table, canonical pk)`.
pub type RowKey = (String, String);

/// A snapshot of rows by key.
pub type Snapshot = BTreeMap<RowKey, Attached>;

/// The `claims` rows for `ids`, optionally locked `FOR UPDATE` (in id order,
/// so two runs cannot deadlock on each other).
#[derive(Clone, Debug)]
pub struct ClaimRow {
    pub id: Uuid,
    /// `claims.agent_id`: who is CREDITED with the claim (since ownership P3,
    /// a supersede successor's writer).
    pub author: Uuid,
    /// The author of the claim's supersede chain's root
    /// (`origin_author_of`): whose claim it is for every selection this
    /// tool makes. Equal to `author` for every claim that is not a supersede
    /// successor written by someone else.
    pub origin_author: Uuid,
    pub owner: Uuid,
    pub visibility: String,
}

/// # Errors
/// The query fails (including a `lock_timeout`).
pub async fn fetch_claims(
    conn: &mut PgConnection,
    ids: &[Uuid],
    for_update: bool,
) -> anyhow::Result<Vec<ClaimRow>> {
    let sql = format!(
        "SELECT c.id, c.agent_id, c.owner_group_id, c.visibility::text, {} FROM claims c \
          WHERE c.id = ANY($1) ORDER BY c.id{}",
        origin_author_of!("c.id"),
        if for_update { " FOR UPDATE OF c" } else { "" }
    );
    let rows = sqlx::query(&sql).bind(ids).fetch_all(&mut *conn).await?;
    Ok(rows
        .iter()
        .map(|r| ClaimRow {
            id: r.get(0),
            author: r.get(1),
            owner: r.get(2),
            visibility: r.get(3),
            origin_author: r.get(4),
        })
        .collect())
}

fn insert_min(out: &mut Snapshot, mut row: Attached) {
    let key = (row.table.clone(), row.pk.clone());
    match out.get_mut(&key) {
        Some(existing) => {
            existing.claims.insert(row.claim);
            existing.neighbours.extend(row.neighbours);
            if row.claim < existing.claim {
                existing.claim = row.claim;
            }
        }
        None => {
            row.claims.insert(row.claim);
            out.insert(key, row);
        }
    }
}

/// Every row attached to `claims` in every non-`claims` table of `specs`.
///
/// # Errors
/// A query fails.
pub async fn fetch_attached(
    conn: &mut PgConnection,
    specs: &[TableSpec],
    claims: &[Uuid],
) -> anyhow::Result<Snapshot> {
    let mut out = Snapshot::new();
    for s in specs {
        match s.kind {
            Kind::Claims => {}
            Kind::Derived => {
                let writer = s
                    .writer
                    .as_ref()
                    .map_or_else(|| "NULL::uuid".to_string(), |w| format!("t.\"{w}\""));
                let ev = if s.name == "evidence" {
                    "t.evidence_type::text, COALESCE(t.labels, ARRAY[]::text[]), \
                     left(t.raw_content, 80)"
                } else {
                    "NULL::text, ARRAY[]::text[], NULL::text"
                };
                let wo = if s.writer_owned {
                    "t.writer_owned"
                } else {
                    "NULL::boolean"
                };
                let sql = format!(
                    "SELECT {pk}, t.claim_id, t.owner_group_id, t.visibility::text, {writer}, {ev}, \
                            {wo} \
                       FROM \"{name}\" t WHERE t.claim_id = ANY($1)",
                    pk = s.pk_expr("t"),
                    name = s.name
                );
                for r in sqlx::query(&sql).bind(claims).fetch_all(&mut *conn).await? {
                    insert_min(
                        &mut out,
                        Attached {
                            table: s.name.clone(),
                            pk: r.get(0),
                            claim: r.get(1),
                            claims: BTreeSet::new(),
                            tenancy: Tenancy {
                                owner: r.get(2),
                                visibility: r.get(3),
                                co_owner: None,
                            },
                            writer: r.get(4),
                            endpoints_public: None,
                            neighbours: BTreeSet::new(),
                            writer_owned: r.get(8),
                            evidence_type: r.get(5),
                            labels: r.get(6),
                            preview: r.get(7),
                        },
                    );
                }
            }
            Kind::Edges => {
                let sql = format!(
                    "SELECT {pk}, c.cid, \
                            e.owner_group_id, e.visibility::text, e.co_owner_group_id, \
                            {EDGE_WRITER_SQL}, (s.v = 'public' AND tt.v = 'public'), \
                            array_remove(ARRAY[ \
                              CASE WHEN e.source_type = 'claim' AND e.source_id <> ALL($1) \
                                   THEN e.source_id END, \
                              CASE WHEN e.target_type = 'claim' AND e.target_id <> ALL($1) \
                                   THEN e.target_id END], NULL) \
                       FROM edges e \
                       CROSS JOIN LATERAL (VALUES \
                            (CASE WHEN e.source_type = 'claim' THEN e.source_id END), \
                            (CASE WHEN e.target_type = 'claim' THEN e.target_id END)) AS c(cid) \
                       CROSS JOIN LATERAL public.epigraph_node_tenancy(e.source_id, e.source_type) s \
                       CROSS JOIN LATERAL public.epigraph_node_tenancy(e.target_id, e.target_type) tt \
                      WHERE ((e.source_type = 'claim' AND e.source_id = ANY($1)) \
                          OR (e.target_type = 'claim' AND e.target_id = ANY($1))) \
                        AND c.cid = ANY($1)",
                    pk = s.pk_expr("e")
                );
                for r in sqlx::query(&sql).bind(claims).fetch_all(&mut *conn).await? {
                    let others: Vec<Uuid> = r.get(7);
                    insert_min(
                        &mut out,
                        Attached {
                            table: s.name.clone(),
                            pk: r.get(0),
                            claim: r.get(1),
                            claims: BTreeSet::new(),
                            tenancy: Tenancy {
                                owner: r.get(2),
                                visibility: r.get(3),
                                co_owner: r.get(4),
                            },
                            writer: r.get(5),
                            endpoints_public: Some(r.get(6)),
                            neighbours: others.into_iter().collect(),
                            writer_owned: None,
                            evidence_type: None,
                            labels: Vec::new(),
                            preview: None,
                        },
                    );
                }
            }
        }
    }
    Ok(out)
}

/// Re-read the tenancy of exactly the rows in `keys`, for the post-write
/// checks. A key that no longer resolves is absent from the result.
///
/// # Errors
/// A query fails.
pub async fn refetch_tenancy(
    conn: &mut PgConnection,
    specs: &[TableSpec],
    claims: &[Uuid],
    keys: &BTreeSet<RowKey>,
) -> anyhow::Result<BTreeMap<RowKey, Tenancy>> {
    let fresh = fetch_attached(conn, specs, claims).await?;
    let mut out = BTreeMap::new();
    for k in keys {
        if let Some(a) = fresh.get(k) {
            out.insert(k.clone(), a.tenancy.clone());
        }
    }
    Ok(out)
}

/// Write `target` tenancy onto the rows of one table, by key. Only rows whose
/// tenancy differs are touched, so the returned count is exactly the number of
/// rows changed.
///
/// `scope` narrows the scan through an indexed column: `claim_id` for a
/// derived table, `id` for edges.
///
/// # Errors
/// The update fails.
pub async fn write_tenancy(
    conn: &mut PgConnection,
    spec: &TableSpec,
    claims: &[Uuid],
    rows: &[(String, Tenancy)],
) -> anyhow::Result<u64> {
    if rows.is_empty() {
        return Ok(0);
    }
    let payload: Vec<Value> = rows
        .iter()
        .map(|(pk, t)| json!({"pk": pk, "o": t.owner, "v": t.visibility, "co": t.co_owner}))
        .collect();
    let (scope, bind_ids): (&str, Vec<Uuid>) = match spec.kind {
        Kind::Derived => ("t.claim_id = ANY($2)", claims.to_vec()),
        Kind::Edges => (
            "t.id = ANY($2)",
            rows.iter()
                .filter_map(|(pk, _)| Uuid::parse_str(pk).ok())
                .collect(),
        ),
        Kind::Claims => bail!("write_tenancy does not write claims"),
    };
    let (set_co, cmp_co) = if spec.kind == Kind::Edges {
        (", co_owner_group_id = m.co", ", t.co_owner_group_id")
    } else {
        ("", "")
    };
    let m_co = if spec.kind == Kind::Edges {
        ", m.co"
    } else {
        ""
    };
    let sql = format!(
        "UPDATE \"{name}\" AS t SET owner_group_id = m.o, visibility = m.v{set_co} \
           FROM jsonb_to_recordset($1::jsonb) AS m(pk text, o uuid, v text, co uuid) \
          WHERE {scope} AND {pk} = m.pk \
            AND (t.owner_group_id, t.visibility::text{cmp_co}) IS DISTINCT FROM (m.o, m.v{m_co})",
        name = spec.name,
        pk = spec.pk_expr("t"),
    );
    let res = sqlx::query(&sql)
        .bind(Value::Array(payload))
        .bind(&bind_ids)
        .execute(&mut *conn)
        .await
        .with_context(|| format!("writing tenancy on {}", spec.name))?;
    Ok(res.rows_affected())
}

/// The cascade's `derived[]` tables whose `claim_id` has NO immediate foreign
/// key to `claims(id)`, read from `pg_constraint` at run time.
///
/// A batch's `SELECT ... FOR UPDATE` on its claims excludes a concurrent
/// derived INSERT only through that foreign key: the INSERT's RI check takes
/// `FOR KEY SHARE` on the parent claim, which `FOR UPDATE` blocks. A table
/// without the key (review measured three: `claim_versions`,
/// `ds_combined_beliefs`, `claim_cluster_membership`) is not excluded, and a
/// concurrent INSERT there both lands on the claim's OLD owner and, through
/// migration 070's statement-level inherit trigger, can rewrite a row the
/// batch already moved and verified after the batch commits. A deferrable key
/// is checked at commit, after the batch's lock may be gone, so it counts as
/// absent.
///
/// # Errors
/// The catalog read fails.
pub async fn unkeyed_tables(
    conn: &mut PgConnection,
    specs: &[TableSpec],
) -> anyhow::Result<Vec<String>> {
    let mut out = Vec::new();
    for s in specs.iter().filter(|s| s.kind == Kind::Derived) {
        let keyed: bool = sqlx::query_scalar(
            "SELECT EXISTS ( \
                SELECT 1 FROM pg_constraint k \
                  JOIN pg_attribute a ON a.attrelid = k.conrelid AND a.attnum = k.conkey[1] \
                 WHERE k.conrelid = to_regclass('public.' || $1) \
                   AND k.contype = 'f' \
                   AND k.confrelid = 'public.claims'::regclass \
                   AND array_length(k.conkey, 1) = 1 \
                   AND a.attname = 'claim_id' \
                   AND NOT k.condeferrable)",
        )
        .bind(&s.name)
        .fetch_one(&mut *conn)
        .await?;
        if !keyed {
            out.push(s.name.clone());
        }
    }
    Ok(out)
}

/// Take `SHARE ROW EXCLUSIVE` on every table [`unkeyed_tables`] named, for the
/// rest of the current transaction.
///
/// That mode blocks every concurrent INSERT/UPDATE/DELETE on the table (and
/// every other holder of the same mode, so two batches cannot deadlock on
/// upgrading it), and still admits plain reads. Held for one short batch. The
/// transaction's `lock_timeout` applies, so a table held by a long writer rolls
/// the batch back instead of stalling it.
///
/// # Errors
/// The lock is not granted within `lock_timeout`.
pub async fn lock_unkeyed_tables(conn: &mut PgConnection, tables: &[String]) -> anyhow::Result<()> {
    if tables.is_empty() {
        return Ok(());
    }
    for t in tables {
        if !is_plain_ident(t) {
            bail!("refusing table name {t:?}");
        }
    }
    let list: Vec<String> = tables.iter().map(|t| format!("public.\"{t}\"")).collect();
    sqlx::query(&format!(
        "LOCK TABLE {} IN SHARE ROW EXCLUSIVE MODE",
        list.join(", ")
    ))
    .execute(&mut *conn)
    .await
    .with_context(|| format!("locking the tables with no key to claims: {tables:?}"))?;
    Ok(())
}

/// The tables every batch of a NARROWING or re-grouping act (`restrict-claims`
/// and `regroup-claims`, apply, dry run and reverse) holds `SHARE ROW
/// EXCLUSIVE` on for its duration: the derived tables with no key to claims
/// ([`unkeyed_tables`]), plus `edges`.
///
/// Why `edges`: a concurrent edge INSERT on a moving claim is stamped by its
/// trigger from the claim as that statement reads it, and an edge has no
/// foreign key to `claims` (its endpoints are polymorphic), so nothing makes
/// it wait for the batch's `FOR UPDATE` on the claim. One that read the claim
/// before the batch's commit would land on the pre-move tuple after the
/// commit, outside every check (for a restriction: a PUBLIC edge on a claim
/// that is now group-private). The lock makes such an INSERT either commit
/// before the batch reads its rows (the batch then sees and moves it) or wait
/// until the batch commits (its trigger, which reads the claim with a fresh
/// snapshot, then sees the move).
///
/// Cost: a batch, dry runs included, blocks every edge write on the instance
/// while it runs; keep batches short.
///
/// `reown-claims` does not use this list: it moves public claims to another
/// public owner, and a public edge's tuple does not depend on its endpoints'
/// owners (migration 120), so a stale stamp there is still the right one.
#[must_use]
pub fn batch_lock_tables(unkeyed: &[String]) -> Vec<String> {
    let mut out: Vec<String> = unkeyed.to_vec();
    if !out.iter().any(|u| u == "edges") {
        out.push("edges".to_string());
    }
    out
}

/// Migration 386's belief recompute work queue. Its enqueue triggers append
/// one row per claim per statement that writes `mass_functions` or a
/// belief-moving `edges` row, so its INSERTS are an echo of rows a census
/// already counts exactly; [`xact_counters`] leaves them out.
pub const RECOMPUTE_QUEUE_TABLE: &str = "belief_recompute_queue";

/// Row-change counters for the current transaction, per `public` table:
/// `(inserted, updated, deleted)`, from `pg_stat_xact_user_tables`.
///
/// The counters include every row a trigger wrote inside this transaction, so
/// a before/after delta is a complete census of what the transaction changed,
/// not only what this module's own statements did.
///
/// One exception: inserts into [`RECOMPUTE_QUEUE_TABLE`] read as zero. Each
/// is written by an enqueue trigger on a `mass_functions` or `edges` row the
/// census counts itself, so an unpredicted queue row implies an unpredicted
/// row the census already refuses; their number depends on how many
/// statements a batch issues, not on which rows it changes. The queue carries
/// no tenancy (it is `tenancy_exempt`, and the application role holds no
/// privilege on it). Its updates and deletes stay counted: only the
/// maintenance drain takes rows off it, and a census batch never does.
///
/// # Errors
/// The query fails.
pub async fn xact_counters(
    conn: &mut PgConnection,
) -> anyhow::Result<BTreeMap<String, (i64, i64, i64)>> {
    let rows: Vec<(String, i64, i64, i64)> = sqlx::query_as(
        "SELECT relname::text, n_tup_ins, n_tup_upd, n_tup_del \
           FROM pg_stat_xact_user_tables WHERE schemaname = 'public'",
    )
    .fetch_all(&mut *conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(n, i, u, d)| {
            let i = if n == RECOMPUTE_QUEUE_TABLE { 0 } else { i };
            (n, (i, u, d))
        })
        .collect())
}

/// The kernel table of readable-set epochs (migration 452): every counter a
/// batch's tenancy changes move is a write to it, so it is one entry of the
/// batch's census.
pub const EPOCHS_TABLE: &str = "readable_set_epochs";

/// Whether narrowing a public claim or edge in this transaction would bump
/// the public row's `narrowed_n` in [`EPOCHS_TABLE`]: migration 452's trigger
/// (197's before it) bumps it once per transaction, on the first
/// public-to-non-public narrowing, guarded by the transaction-local
/// `epigraph.readable_set_narrowed_xact`. False on a database without the
/// table. Below 452 the old counters still move and no expectation names them,
/// so a mover's census refuses the batch.
///
/// A census that must account for every row its transaction changed reads
/// this before its first narrowing write and, when it is true, ADDS one update
/// to its [`EPOCHS_TABLE`] entry, which [`MapEpochs::expect_into`] also adds
/// to.
///
/// # Errors
/// The query fails.
pub async fn layout_epoch_bump_due(conn: &mut PgConnection) -> anyhow::Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT to_regclass('public.readable_set_epochs') IS NOT NULL \
            AND current_setting('epigraph.readable_set_narrowed_xact', true) \
                IS DISTINCT FROM txid_current()::text",
    )
    .fetch_one(&mut *conn)
    .await?)
}

/// `(row id, row owner, row visibility, parent owner, parent visibility)`;
/// the parent half is `None` for a row whose workflow no longer exists.
type RowAndParentPair = (Uuid, Uuid, String, Option<Uuid>, Option<String>);

/// The recorded workflow runs (`behavioral_executions`, migration 240,
/// backlog 88cf603b) and outcome reports (`workflow_outcome_reports`,
/// migration 363) a batch's tenancy changes re-stamp, accounted exactly.
///
/// A run carries its workflow's `(owner_group_id, visibility)`: the
/// `workflows` row when one has the run's `workflow_id`, else the flat
/// workflow claim. 240's follow triggers re-stamp a parent's runs when the
/// parent's pair changes, so a batch that narrows, moves or restores a claim
/// or a workflow row also updates every run of it whose pair differs. Since
/// 363 an outcome report carries its `workflows` row's pair the same way, and
/// 363's follow trigger re-stamps it. Those updates are rows the batch's
/// census must account for.
///
/// Since 363 a run or report written by a reporter WITHOUT authority over the
/// workflow is `reporter_owned`: it belongs to the reporter's own group and
/// no follow trigger moves it. Such rows are neither snapshotted nor checked
/// here; the batch never changes them, and they never carry their parent's
/// pair.
///
/// A batch takes [`RunsFollow::before`] with its `counters_before` (before its
/// first write), naming every parent it may re-tenant (a superset is fine: the
/// count is a before/after difference, not a prediction), calls
/// [`RunsFollow::step`] after each statement that may move one of them, and
/// adds [`RunsFollow::expect_into`] to its expected counts. The steps matter
/// because a batch may move one row twice: the claims UPDATE carries a claim's
/// evidence along, and a keep-writer restore or a reversal then puts some of it
/// back. The follow trigger fires both times, so one before/after difference
/// over the whole batch counts such a follower once, or not at all when it ends
/// where it began, and the batch rolls back. The last call also CHECKS the
/// follow: each of those runs and reports must now carry its parent's pair,
/// so a row left behind (a follow trigger lost or disabled) fails the batch
/// rather than staying readable to its parent's old readers. A no-op on a
/// database before 240, where runs carry no tenancy; the report half is a
/// no-op before 363.
///
/// Since migration 421 (backlog 95c3f4fc) the same holds for the
/// `provenance_log` rows about a re-tenanted record: 421's follow triggers on
/// `claims`, `evidence`, `reasoning_traces` and `edges` re-stamp a record's
/// rows when its pair changes, so a batch also updates every such row whose
/// pair differs. The snapshot names the rows about the parents themselves,
/// their evidence and traces, and every edge with an endpoint among the
/// parents or their evidence (a superset of what a batch re-tenants), and
/// each must afterwards carry its record's pair (with an edge's co-owner).
/// An orphan row (`tenancy_basis = 'orphan'`) has no record and no follow
/// moves it. The provenance half is a no-op before 421. Since migration 457
/// (backlog 4e88eb1c) a group-visible row that carries a `patch_payload` is
/// not widened with its record, and once left behind does not follow it: such
/// a row may stand where it stood before the batch ([`stayed_behind`]), unless
/// its record ends at the pair the row was written under: then it returns.
///
/// Since migration 426 (backlog 75d6dd3c) an `experiments` row carries its
/// hypothesis claim's pair and an `experiment_results` row its experiment's;
/// 426's follow triggers re-stamp a claim's experiments, and an experiment's
/// results, when the parent's pair changes. The snapshot names the experiments
/// of the parents and their results, and each must afterwards carry its
/// parent's pair. The experiment halves are a no-op before 426.
///
/// Since migration 494 (backlog 4e639884) a run's recorded revisions are
/// `provenance_log` rows that follow the run, so the snapshot names those of
/// the parents' experiments too. A no-op before 494. A run WITHOUT a hypothesis
/// follows no claim and is never in a snapshot.
///
/// Since migration 472 (backlog 75d6dd3c) an `analyses` row carries the pair its
/// concluded claims decide, and 472's follow trigger derives it again when one
/// of them changes its pair. The snapshot names the analyses that conclude on a
/// parent, and the provenance rows about them; each analysis must afterwards
/// carry what the derivation answers. That half is a no-op before 472.
///
/// Since migration 449 (backlog 770e32e0) an `evidence_embeddings` row carries
/// its EVIDENCE row's pair, and 449's follow trigger on `evidence` re-stamps
/// it when that pair changes. The snapshot names the rows of the parents'
/// evidence. That half is a no-op before 449.
///
/// Since migration 471 (backlog 915dc064) the record of a resolution claim
/// carries that claim's pair (`epigraph_claim_resolutions_follow`). The
/// snapshot names the records of the resolutions among the parents: a batch
/// moves a resolution as one of its own claims (`resolutions::Links`), so a
/// record that changed for any other claim fails the census. A no-op before
/// 471.
#[derive(Debug, Default)]
pub struct RunsFollow {
    /// Run id -> `(owner_group_id, visibility)` before the batch's first write.
    before: BTreeMap<Uuid, (Uuid, String)>,
    /// Plan-tenanted report id -> `(owner_group_id, visibility)` before the
    /// batch's first write; empty before migration 363.
    reports_before: BTreeMap<Uuid, (Uuid, String)>,
    /// Provenance row id -> `(owner_group_id, visibility, co_owner_group_id)`
    /// before the batch's first write; empty before migration 421.
    provenance_before: BTreeMap<Uuid, ProvenancePair>,
    /// The payload rows of `provenance_before` that already stood apart from
    /// their record before the batch's first write (migration 457).
    provenance_apart: BTreeSet<Uuid>,
    /// Payload rows that a closed step moved to a pair that is not their
    /// record's: a follow either brings such a row to its record or leaves it
    /// where it stood, so these are never read as left behind.
    provenance_misplaced: BTreeSet<Uuid>,
    /// Experiment id -> `(owner_group_id, visibility)` before the batch's
    /// first write; empty before migration 426.
    experiments_before: BTreeMap<Uuid, (Uuid, String)>,
    /// Experiment result id -> `(owner_group_id, visibility)` before the
    /// batch's first write; empty before migration 426.
    experiment_results_before: BTreeMap<Uuid, (Uuid, String)>,
    /// Analysis id -> `(owner_group_id, visibility)` before the batch's first
    /// write; empty before migration 472.
    analyses_before: BTreeMap<Uuid, (Uuid, String)>,
    /// `(evidence id, space id)` -> `(owner_group_id, visibility)` of each
    /// evidence vector before the batch's first write; empty before migration
    /// 449.
    evidence_embeddings_before: BTreeMap<(Uuid, Uuid), (Uuid, String)>,
    /// The parents the snapshot was taken for.
    parents: Vec<Uuid>,
    /// Table -> rows re-stamped in the steps already taken. The `*_before`
    /// maps then hold the pairs as the last of those steps left them.
    stepped: BTreeMap<&'static str, i64>,
    /// Resolution claim id -> its record's `(owner_group_id, visibility)`
    /// before the batch's first write; empty before migration 471.
    resolutions_before: BTreeMap<Uuid, (Uuid, String)>,
}

/// A `provenance_log` row's `(owner_group_id, visibility, co_owner_group_id)`.
type ProvenancePair = (Uuid, String, Option<Uuid>);

/// The `provenance_log` rows (migration 421) about the records a batch over
/// `$1` (claim or workflow ids) may re-tenant: the parents, their evidence
/// and traces, and every edge with an endpoint among the parents or their
/// evidence. Orphans are left out: no follow moves them.
///
/// [`PROVENANCE_OF_ANALYSES_SQL`] adds the rows about the analyses and
/// [`PROVENANCE_OF_RUNS_SQL`] those about the runs.
const PROVENANCE_OF_PARENTS_SQL: &str = "\
    WITH ev AS (SELECT id FROM evidence WHERE claim_id = ANY($1)), \
         tr AS (SELECT id FROM reasoning_traces WHERE claim_id = ANY($1)), \
         ed AS (SELECT id FROM edges WHERE source_id = ANY($1) OR target_id = ANY($1) \
                UNION SELECT id FROM edges WHERE source_id IN (SELECT id FROM ev) \
                UNION SELECT id FROM edges WHERE target_id IN (SELECT id FROM ev)) \
    SELECT p.id, p.owner_group_id, p.visibility::text, p.co_owner_group_id \
      FROM provenance_log p \
     WHERE p.tenancy_basis = 'record' \
       AND ((p.record_type = 'claim' AND p.record_id = ANY($1)) \
         OR (p.record_type = 'evidence' AND p.record_id IN (SELECT id FROM ev)) \
         OR (p.record_type = 'trace' AND p.record_id IN (SELECT id FROM tr)) \
         OR (p.record_type = 'edge' AND p.record_id IN (SELECT id FROM ed)))";

/// The `provenance_log` rows about the analyses that conclude on a claim of
/// `$1`; only on a database with migration 472.
const PROVENANCE_OF_ANALYSES_SQL: &str = "\
    SELECT p.id, p.owner_group_id, p.visibility::text, p.co_owner_group_id \
      FROM provenance_log p JOIN analyses a ON a.id = p.record_id \
     WHERE p.tenancy_basis = 'record' AND p.record_type = 'analysis' \
       AND a.concluded_claim_ids && $1";

/// The `provenance_log` rows about the runs that test a claim of `$1`, one per
/// recorded revision; only on a database with migration 494.
const PROVENANCE_OF_RUNS_SQL: &str = "\
    SELECT p.id, p.owner_group_id, p.visibility::text, p.co_owner_group_id \
      FROM provenance_log p JOIN experiments x ON x.id = p.record_id \
     WHERE p.tenancy_basis = 'record' AND p.record_type = 'experiment' \
       AND x.hypothesis_id = ANY($1)";

/// `provenance_log` rows by id with their record's CURRENT pair, or NULLs
/// when the record no longer exists (or is of a kind a batch never moves), and
/// whether the row carries a payload (migration 457). A run is read only from
/// migration 494 on ([`provenance_and_record_sql`]): below 426 `experiments`
/// has no pair to read, and below 494 no row is about one.
const PROVENANCE_AND_RECORD_SQL: &str = "\
    SELECT p.id, p.owner_group_id, p.visibility::text, p.co_owner_group_id, \
           COALESCE(c.owner_group_id, e.owner_group_id, t.owner_group_id, g.owner_group_id{RUN_OWNER}), \
           COALESCE(c.visibility::text, e.visibility::text, t.visibility::text, \
                    g.visibility::text{RUN_VISIBILITY}), \
           g.co_owner_group_id, \
           p.patch_payload IS NOT NULL \
      FROM provenance_log p \
      LEFT JOIN claims c ON p.record_type = 'claim' AND c.id = p.record_id \
      LEFT JOIN evidence e ON p.record_type = 'evidence' AND e.id = p.record_id \
      LEFT JOIN reasoning_traces t ON p.record_type = 'trace' AND t.id = p.record_id \
      LEFT JOIN edges g ON p.record_type = 'edge' AND g.id = p.record_id \
      {RUN_JOIN} \
     WHERE p.id = ANY($1)";

/// [`PROVENANCE_AND_RECORD_SQL`] for this database.
async fn provenance_and_record_sql(conn: &mut PgConnection) -> anyhow::Result<String> {
    let [owner, visibility, join] = if has_column(conn, "experiments", "revision").await? {
        [
            ", x.owner_group_id",
            ", x.visibility::text",
            "LEFT JOIN experiments x ON p.record_type = 'experiment' AND x.id = p.record_id",
        ]
    } else {
        ["", "", ""]
    };
    Ok(PROVENANCE_AND_RECORD_SQL
        .replace("{RUN_OWNER}", owner)
        .replace("{RUN_VISIBILITY}", visibility)
        .replace("{RUN_JOIN}", join))
}

/// A row of [`PROVENANCE_AND_RECORD_SQL`].
type ProvenanceAndRecord = (
    Uuid,
    Uuid,
    String,
    Option<Uuid>,
    Option<Uuid>,
    Option<String>,
    Option<Uuid>,
    bool,
);

/// The pair each payload row was written under (migration 457). A row written
/// before 457 has none.
const PROVENANCE_WRITTEN_SQL: &str = "\
    SELECT provenance_id, written_owner_group_id, written_visibility::text, \
           written_co_owner_group_id \
      FROM provenance_log_written_tenancy WHERE provenance_id = ANY($1)";

/// The written pairs of `ids`; empty on a database without migration 457, where
/// every row follows its record and none is read as kept because of it.
///
/// `to_regclass`, not `information_schema`, which hides a table from a login
/// without privileges on it: such a login must fail here, not pass for a
/// database without 457.
///
/// # Errors
/// The table exists and this login may not read it, or a query fails.
async fn written_pairs(
    conn: &mut PgConnection,
    ids: &[Uuid],
) -> anyhow::Result<BTreeMap<Uuid, ProvenancePair>> {
    let present: bool = sqlx::query_scalar(
        "SELECT to_regclass('public.provenance_log_written_tenancy') IS NOT NULL",
    )
    .fetch_one(&mut *conn)
    .await?;
    if !present {
        return Ok(BTreeMap::new());
    }
    let rows: Vec<(Uuid, Uuid, String, Option<Uuid>)> = sqlx::query_as(PROVENANCE_WRITTEN_SQL)
        .bind(ids)
        .fetch_all(&mut *conn)
        .await
        .context("reading the pairs the batch's provenance rows were written under")?;
    Ok(rows
        .into_iter()
        .map(|(id, g, v, co)| (id, (g, v, co)))
        .collect())
}

/// Whether migration 457 leaves a group-visible payload row at `row` when its
/// record ends at `record`: the record is public, or was co-owned by two groups
/// and is now one of them's alone, or the row stood `apart` from it already.
/// Never when `record` is the pair the row was `written` under: it returns.
fn stayed_behind(
    row: &ProvenancePair,
    record: &ProvenancePair,
    apart: bool,
    written: Option<&ProvenancePair>,
) -> bool {
    if written == Some(record) {
        return false;
    }
    let (owner, visibility, co_owner) = row;
    let (now_owner, now_visibility, now_co_owner) = record;
    visibility == "group"
        && (apart
            || now_visibility == "public"
            || (now_co_owner.is_none()
                && co_owner.is_some_and(|co| *now_owner == co || now_owner == owner)))
}

impl RunsFollow {
    /// The current pair of every run of `parents` (claim or workflow ids)
    /// and, since migration 363, of every plan-tenanted outcome report of
    /// them. `None` before migration 240.
    ///
    /// # Errors
    /// A query fails.
    pub async fn before(conn: &mut PgConnection, parents: &[Uuid]) -> anyhow::Result<Option<Self>> {
        if !has_column(conn, "behavioral_executions", "owner_group_id").await? {
            return Ok(None);
        }
        // 363: a reporter-owned run is the reporter's, and nothing follows it.
        let runs_sql = if has_column(conn, "behavioral_executions", "reporter_owned").await? {
            "SELECT id, owner_group_id, visibility::text FROM behavioral_executions \
              WHERE workflow_id = ANY($1) AND NOT reporter_owned"
        } else {
            "SELECT id, owner_group_id, visibility::text FROM behavioral_executions \
              WHERE workflow_id = ANY($1)"
        };
        let rows: Vec<(Uuid, Uuid, String)> = sqlx::query_as(runs_sql)
            .bind(parents)
            .fetch_all(&mut *conn)
            .await
            .context("reading the runs of the batch's parents")?;
        let reports: Vec<(Uuid, Uuid, String)> =
            if has_column(conn, "workflow_outcome_reports", "owner_group_id").await? {
                sqlx::query_as(
                    "SELECT id, owner_group_id, visibility::text FROM workflow_outcome_reports \
                      WHERE workflow_id = ANY($1) AND NOT reporter_owned",
                )
                .bind(parents)
                .fetch_all(&mut *conn)
                .await
                .context("reading the outcome reports of the batch's parents")?
            } else {
                Vec::new()
            };
        let mut provenance: Vec<(Uuid, Uuid, String, Option<Uuid>)> =
            if has_column(conn, "provenance_log", "tenancy_basis").await? {
                sqlx::query_as(PROVENANCE_OF_PARENTS_SQL)
                    .bind(parents)
                    .fetch_all(&mut *conn)
                    .await
                    .context("reading the provenance rows of the batch's parents")?
            } else {
                Vec::new()
            };
        // 472: an analysis follows the claims it concludes on, and the ledger
        // rows about it follow the analysis.
        let analyses: Vec<(Uuid, Uuid, String)> =
            if has_column(conn, "analyses", "concluded_claim_ids").await? {
                let rows: Vec<(Uuid, Uuid, String, Option<Uuid>)> =
                    sqlx::query_as(PROVENANCE_OF_ANALYSES_SQL)
                        .bind(parents)
                        .fetch_all(&mut *conn)
                        .await
                        .context("reading the provenance rows of the batch's analyses")?;
                provenance.extend(rows);
                sqlx::query_as(
                    "SELECT id, owner_group_id, visibility::text FROM analyses \
                      WHERE concluded_claim_ids && $1",
                )
                .bind(parents)
                .fetch_all(&mut *conn)
                .await
                .context("reading the analyses that conclude on the batch's parents")?
            } else {
                Vec::new()
            };
        // 494: the recorded revisions of a claim's runs follow the run.
        if has_column(conn, "experiments", "revision").await? {
            let rows: Vec<(Uuid, Uuid, String, Option<Uuid>)> =
                sqlx::query_as(PROVENANCE_OF_RUNS_SQL)
                    .bind(parents)
                    .fetch_all(&mut *conn)
                    .await
                    .context("reading the recorded revisions of the batch's runs")?;
            provenance.extend(rows);
        }
        // 457: a payload row already apart from its record stays there.
        let provenance_ids: Vec<Uuid> = provenance.iter().map(|(id, ..)| *id).collect();
        let provenance_apart: BTreeSet<Uuid> = if provenance_ids.is_empty() {
            BTreeSet::new()
        } else {
            let sql = provenance_and_record_sql(conn).await?;
            let rows: Vec<ProvenanceAndRecord> = sqlx::query_as(&sql)
                .bind(&provenance_ids)
                .fetch_all(&mut *conn)
                .await
                .context("reading the records of the batch's provenance rows")?;
            rows.into_iter()
                .filter(|(_, g, vis, co, rg, rv, rco, payload)| {
                    *payload && (Some(*g), Some(vis), *co) != (*rg, rv.as_ref(), *rco)
                })
                .map(|(id, ..)| id)
                .collect()
        };
        // 426: a claim's experiments and their results follow the claim.
        let (experiments, experiment_results): (Vec<(Uuid, Uuid, String)>, Vec<_>) =
            if has_column(conn, "experiments", "owner_group_id").await? {
                let experiments = sqlx::query_as(
                    "SELECT id, owner_group_id, visibility::text FROM experiments \
                      WHERE hypothesis_id = ANY($1)",
                )
                .bind(parents)
                .fetch_all(&mut *conn)
                .await
                .context("reading the experiments of the batch's parents")?;
                let results: Vec<(Uuid, Uuid, String)> = sqlx::query_as(
                    "SELECT r.id, r.owner_group_id, r.visibility::text \
                       FROM experiment_results r \
                       JOIN experiments x ON x.id = r.experiment_id \
                      WHERE x.hypothesis_id = ANY($1)",
                )
                .bind(parents)
                .fetch_all(&mut *conn)
                .await
                .context("reading the experiment results of the batch's parents")?;
                (experiments, results)
            } else {
                (Vec::new(), Vec::new())
            };
        // 449: an evidence row's vectors follow the evidence row.
        let evidence_embeddings: Vec<(Uuid, Uuid, Uuid, String)> =
            if has_column(conn, "evidence_embeddings", "owner_group_id").await? {
                sqlx::query_as(
                    "SELECT v.evidence_id, v.space_id, v.owner_group_id, v.visibility::text \
                       FROM evidence_embeddings v \
                       JOIN evidence e ON e.id = v.evidence_id \
                      WHERE e.claim_id = ANY($1)",
                )
                .bind(parents)
                .fetch_all(&mut *conn)
                .await
                .context("reading the evidence vectors of the batch's parents")?
            } else {
                Vec::new()
            };
        // 471: a resolution claim's record follows the claim.
        let resolutions: Vec<(Uuid, Uuid, String)> =
            if has_column(conn, "claim_resolutions", "owner_group_id").await? {
                sqlx::query_as(
                    "SELECT resolution_claim_id, owner_group_id, visibility::text \
                       FROM claim_resolutions WHERE resolution_claim_id = ANY($1)",
                )
                .bind(parents)
                .fetch_all(&mut *conn)
                .await
                .context("reading the resolution records of the batch's parents")?
            } else {
                Vec::new()
            };
        Ok(Some(Self {
            resolutions_before: resolutions
                .into_iter()
                .map(|(id, g, v)| (id, (g, v)))
                .collect(),
            before: rows.into_iter().map(|(id, g, v)| (id, (g, v))).collect(),
            reports_before: reports.into_iter().map(|(id, g, v)| (id, (g, v))).collect(),
            provenance_before: provenance
                .into_iter()
                .map(|(id, g, v, co)| (id, (g, v, co)))
                .collect(),
            provenance_apart,
            provenance_misplaced: BTreeSet::new(),
            experiments_before: experiments
                .into_iter()
                .map(|(id, g, v)| (id, (g, v)))
                .collect(),
            experiment_results_before: experiment_results
                .into_iter()
                .map(|(id, g, v)| (id, (g, v)))
                .collect(),
            analyses_before: analyses
                .into_iter()
                .map(|(id, g, v)| (id, (g, v)))
                .collect(),
            evidence_embeddings_before: evidence_embeddings
                .into_iter()
                .map(|(e, s, g, v)| ((e, s), (g, v)))
                .collect(),
            parents: parents.to_vec(),
            stepped: BTreeMap::new(),
        }))
    }

    /// Close one write step: count every follower whose pair changed since the
    /// previous step (one UPDATE each), and measure the next step from here.
    /// Call it after each statement that may move a parent, an evidence row, a
    /// trace or an edge. Missing one can only fail the batch, never pass it: a
    /// follower that moved twice is then counted at most once. A no-op on
    /// `None` (before migration 240).
    ///
    /// # Errors
    /// A query fails.
    pub async fn step(follow: &mut Option<Self>, conn: &mut PgConnection) -> anyhow::Result<()> {
        let Some(f) = follow else {
            return Ok(());
        };
        let Some(now) = Self::before(conn, &f.parents).await? else {
            return Ok(());
        };
        let mut add = |table: &'static str, n: i64| {
            if n > 0 {
                *f.stepped.entry(table).or_default() += n;
            }
        };
        add("behavioral_executions", moved(&f.before, &now.before));
        add(
            "workflow_outcome_reports",
            moved(&f.reports_before, &now.reports_before),
        );
        add(
            "provenance_log",
            moved(&f.provenance_before, &now.provenance_before),
        );
        add(
            "experiments",
            moved(&f.experiments_before, &now.experiments_before),
        );
        add(
            "experiment_results",
            moved(&f.experiment_results_before, &now.experiment_results_before),
        );
        add("analyses", moved(&f.analyses_before, &now.analyses_before));
        add(
            "evidence_embeddings",
            moved(
                &f.evidence_embeddings_before,
                &now.evidence_embeddings_before,
            ),
        );
        add(
            "claim_resolutions",
            moved(&f.resolutions_before, &now.resolutions_before),
        );
        // Before the maps are overwritten: afterwards nothing says the row moved
        // inside this batch. `provenance_apart` itself is not refreshed, which
        // would excuse a row that missed its follow.
        f.provenance_misplaced.extend(
            now.provenance_apart
                .iter()
                .copied()
                .filter(|id| f.provenance_before.get(id) != now.provenance_before.get(id)),
        );
        f.before = now.before;
        f.resolutions_before = now.resolutions_before;
        f.reports_before = now.reports_before;
        f.provenance_before = now.provenance_before;
        f.experiments_before = now.experiments_before;
        f.experiment_results_before = now.experiment_results_before;
        f.analyses_before = now.analyses_before;
        f.evidence_embeddings_before = now.evidence_embeddings_before;
        Ok(())
    }

    /// Add the runs, reports, provenance rows, experiments, experiment
    /// results, analyses and evidence vectors whose pair changed to `expected[<table>]`
    /// (one UPDATE each per step, the closed steps plus whatever moved since
    /// the last), and return one violation per row that does not now carry its
    /// parent's pair.
    ///
    /// # Errors
    /// A query fails.
    pub async fn expect_into(
        &self,
        conn: &mut PgConnection,
        expected: &mut BTreeMap<String, (i64, i64, i64)>,
    ) -> anyhow::Result<Vec<String>> {
        let mut v = Vec::new();
        for (table, n) in &self.stepped {
            expected.entry((*table).to_string()).or_default().1 += n;
        }
        if !self.before.is_empty() {
            let ids: Vec<Uuid> = self.before.keys().copied().collect();
            let rows: Vec<RowAndParentPair> = sqlx::query_as(
                "SELECT be.id, be.owner_group_id, be.visibility::text, \
                        COALESCE(w.owner_group_id, c.owner_group_id), \
                        COALESCE(w.visibility::text, c.visibility::text) \
                   FROM behavioral_executions be \
                   LEFT JOIN workflows w ON w.id = be.workflow_id \
                   LEFT JOIN claims c ON c.id = be.workflow_id \
                  WHERE be.id = ANY($1)",
            )
            .bind(&ids)
            .fetch_all(&mut *conn)
            .await
            .context("re-reading the runs of the batch's parents")?;
            tally(
                &self.before,
                rows,
                "behavioral_executions",
                ("the run", "its workflow"),
                "240",
                expected,
                &mut v,
            );
        }
        if !self.reports_before.is_empty() {
            let ids: Vec<Uuid> = self.reports_before.keys().copied().collect();
            let rows: Vec<RowAndParentPair> = sqlx::query_as(
                "SELECT r.id, r.owner_group_id, r.visibility::text, \
                        w.owner_group_id, w.visibility::text \
                   FROM workflow_outcome_reports r \
                   LEFT JOIN workflows w ON w.id = r.workflow_id \
                  WHERE r.id = ANY($1)",
            )
            .bind(&ids)
            .fetch_all(&mut *conn)
            .await
            .context("re-reading the outcome reports of the batch's parents")?;
            tally(
                &self.reports_before,
                rows,
                "workflow_outcome_reports",
                ("the report", "its workflow"),
                "363",
                expected,
                &mut v,
            );
        }
        if !self.provenance_before.is_empty() {
            let ids: Vec<Uuid> = self.provenance_before.keys().copied().collect();
            let sql = provenance_and_record_sql(conn).await?;
            let rows: Vec<ProvenanceAndRecord> = sqlx::query_as(&sql)
                .bind(&ids)
                .fetch_all(&mut *conn)
                .await
                .context("re-reading the provenance rows of the batch's parents")?;
            let written = written_pairs(conn, &ids).await?;
            let mut changed = 0_i64;
            for (id, g, vis, co, rg, rv, rco, payload) in rows {
                let now = (g, vis, co);
                let moved = self.provenance_before.get(&id) != Some(&now);
                if moved {
                    changed += 1;
                }
                let (Some(rg), Some(rv)) = (rg, rv) else {
                    continue;
                };
                let record = (rg, rv, rco);
                let kept = payload
                    && !moved
                    && !self.provenance_misplaced.contains(&id)
                    && stayed_behind(
                        &now,
                        &record,
                        self.provenance_apart.contains(&id),
                        written.get(&id),
                    );
                if now != record && !kept {
                    let ((g, vis, co), (rg, rv, rco)) = (now, record);
                    v.push(format!(
                        "provenance_log {id}: the row carries ({vis}, {g}, co-owner {co:?}) \
                         but its record is ({rv}, {rg}, co-owner {rco:?}); the row neither \
                         followed its record nor may stay behind it (the follow function of \
                         migrations 421 and 457)"
                    ));
                }
            }
            if changed > 0 {
                expected.entry("provenance_log".to_string()).or_default().1 += changed;
            }
        }
        if !self.experiments_before.is_empty() {
            let ids: Vec<Uuid> = self.experiments_before.keys().copied().collect();
            let rows: Vec<RowAndParentPair> = sqlx::query_as(
                "SELECT x.id, x.owner_group_id, x.visibility::text, \
                        c.owner_group_id, c.visibility::text \
                   FROM experiments x \
                   LEFT JOIN claims c ON c.id = x.hypothesis_id \
                  WHERE x.id = ANY($1)",
            )
            .bind(&ids)
            .fetch_all(&mut *conn)
            .await
            .context("re-reading the experiments of the batch's parents")?;
            tally(
                &self.experiments_before,
                rows,
                "experiments",
                ("the experiment", "its hypothesis"),
                "426",
                expected,
                &mut v,
            );
        }
        if !self.experiment_results_before.is_empty() {
            let ids: Vec<Uuid> = self.experiment_results_before.keys().copied().collect();
            let rows: Vec<RowAndParentPair> = sqlx::query_as(
                "SELECT r.id, r.owner_group_id, r.visibility::text, \
                        x.owner_group_id, x.visibility::text \
                   FROM experiment_results r \
                   LEFT JOIN experiments x ON x.id = r.experiment_id \
                  WHERE r.id = ANY($1)",
            )
            .bind(&ids)
            .fetch_all(&mut *conn)
            .await
            .context("re-reading the experiment results of the batch's parents")?;
            tally(
                &self.experiment_results_before,
                rows,
                "experiment_results",
                ("the result", "its experiment"),
                "426",
                expected,
                &mut v,
            );
        }
        if !self.analyses_before.is_empty() {
            let ids: Vec<Uuid> = self.analyses_before.keys().copied().collect();
            let rows: Vec<RowAndParentPair> = sqlx::query_as(
                "SELECT a.id, a.owner_group_id, a.visibility::text, d.g, d.v::text \
                   FROM analyses a \
                  CROSS JOIN LATERAL public.epigraph_analysis_conclusion_tenancy( \
                            a.concluded_claim_ids, a.agent_id, a.owner_group_id) d \
                  WHERE a.id = ANY($1)",
            )
            .bind(&ids)
            .fetch_all(&mut *conn)
            .await
            .context("re-reading the analyses that conclude on the batch's parents")?;
            tally(
                &self.analyses_before,
                rows,
                "analyses",
                ("the analysis", "what its conclusions decide"),
                "472",
                expected,
                &mut v,
            );
        }
        if !self.evidence_embeddings_before.is_empty() {
            let ids: Vec<Uuid> = self
                .evidence_embeddings_before
                .keys()
                .map(|(e, _)| *e)
                .collect();
            let rows: Vec<(Uuid, Uuid, Uuid, String, Uuid, String)> = sqlx::query_as(
                "SELECT v.evidence_id, v.space_id, v.owner_group_id, v.visibility::text, \
                        e.owner_group_id, e.visibility::text \
                   FROM evidence_embeddings v \
                   JOIN evidence e ON e.id = v.evidence_id \
                  WHERE v.evidence_id = ANY($1)",
            )
            .bind(&ids)
            .fetch_all(&mut *conn)
            .await
            .context("re-reading the evidence vectors of the batch's parents")?;
            let mut changed = 0_i64;
            for (e, s, g, vis, eg, ev) in rows {
                if (eg, ev.as_str()) != (g, vis.as_str()) {
                    v.push(format!(
                        "evidence_embeddings ({e}, {s}): the vector carries ({vis}, {g}) but \
                         its evidence row is ({ev}, {eg}); migration 449's follow trigger did \
                         not re-stamp it"
                    ));
                }
                if self.evidence_embeddings_before.get(&(e, s)) != Some(&(g, vis)) {
                    changed += 1;
                }
            }
            if changed > 0 {
                expected
                    .entry("evidence_embeddings".to_string())
                    .or_default()
                    .1 += changed;
            }
        }
        if !self.resolutions_before.is_empty() {
            let ids: Vec<Uuid> = self.resolutions_before.keys().copied().collect();
            let rows: Vec<RowAndParentPair> = sqlx::query_as(
                "SELECT r.resolution_claim_id, r.owner_group_id, r.visibility::text, \
                        c.owner_group_id, c.visibility::text \
                   FROM claim_resolutions r \
                   LEFT JOIN claims c ON c.id = r.resolution_claim_id \
                  WHERE r.resolution_claim_id = ANY($1)",
            )
            .bind(&ids)
            .fetch_all(&mut *conn)
            .await
            .context("re-reading the resolution records of the batch's parents")?;
            tally(
                &self.resolutions_before,
                rows,
                "claim_resolutions",
                ("the record", "its resolution claim"),
                "471",
                expected,
                &mut v,
            );
        }
        Ok(v)
    }
}

/// How many rows of `before` stand elsewhere in `now`. A row in only one of
/// the two is not a move.
fn moved<K: Ord, P: PartialEq>(before: &BTreeMap<K, P>, now: &BTreeMap<K, P>) -> i64 {
    let n = before
        .iter()
        .filter(|(k, was)| now.get(k).is_some_and(|is| is != *was))
        .count();
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// One half of [`RunsFollow::expect_into`]: count the rows of `table` whose
/// pair moved since `before` into `expected[table]`'s updates, and push a
/// violation for each that does not carry its parent's pair now. `what` and
/// `parent` name the row and its parent in that violation.
fn tally(
    before: &BTreeMap<Uuid, (Uuid, String)>,
    rows: Vec<RowAndParentPair>,
    table: &str,
    (what, parent): (&str, &str),
    migration: &str,
    expected: &mut BTreeMap<String, (i64, i64, i64)>,
    v: &mut Vec<String>,
) {
    let mut changed = 0_i64;
    for (id, g, vis, pg, pv) in rows {
        if before.get(&id) != Some(&(g, vis.clone())) {
            changed += 1;
        }
        if let (Some(pg), Some(pv)) = (pg, pv) {
            if (pg, pv.as_str()) != (g, vis.as_str()) {
                v.push(format!(
                    "{table} {id}: {what} carries ({vis}, {g}) but {parent} is ({pv}, \
                     {pg}); migration {migration}'s follow trigger did not re-stamp it"
                ));
            }
        }
    }
    if changed > 0 {
        expected.entry(table.to_string()).or_default().1 += changed;
    }
}

/// The world group: the key of the public row's epochs (migration 452).
const WORLD_GROUP: Uuid = Uuid::from_u128(0);

/// The `n` and `left_n` writes to `readable_set_epochs` a batch's tenancy
/// changes make (migration 452, 210's rules), accounted as precisely as
/// [`layout_epoch_bump_due`] accounts `narrowed_n`.
///
/// The triggers bump the counters of every group (a "map" below, for the
/// Atlas maps first built on them) whose readable set a claim, edge or
/// evidence row enters or leaves: `n` for
/// every key of the row's old and new SIGNATURE, `left_n` for every key of the
/// old one unless the row became public. Each counter moves at most once per
/// map per transaction, and the bump writes `n` and `left_n` in separate
/// statements, so what a transaction writes depends only on the SETS of keys
/// it touched: one INSERT per map with no row yet, one UPDATE per existing map
/// whose `n` this transaction had not bumped, and one UPDATE per departed map
/// whose `left_n` it had not bumped. A map is the world group's or a `team` /
/// `community` group's; any other key bumps nothing.
///
/// A batch takes this snapshot with its `counters_before` (before its first
/// write, which may bump), records every tenancy change its census accounts
/// for, in the steps the census counts them (a row the trigger moved and the
/// batch then rewrote is two changes), and adds [`MapEpochs::expect_into`] to
/// its expected counts. A row the batch did not account for that changes
/// tenancy can bump a map the prediction does not hold, and the census then
/// refuses it like any other unpredicted row.
#[derive(Debug, Default)]
pub struct MapEpochs {
    /// Existing rows: `(n bumped in this transaction, left_n bumped in it)`.
    rows: BTreeMap<Uuid, (bool, bool)>,
    changed: BTreeSet<Uuid>,
    left: BTreeSet<Uuid>,
}

impl MapEpochs {
    /// The epoch rows as this transaction sees them now; `None` on a database
    /// without the table (below migration 452).
    ///
    /// # Errors
    /// The query fails.
    pub async fn before(conn: &mut PgConnection) -> anyhow::Result<Option<Self>> {
        let present: bool =
            sqlx::query_scalar("SELECT to_regclass('public.readable_set_epochs') IS NOT NULL")
                .fetch_one(&mut *conn)
                .await?;
        if !present {
            return Ok(None);
        }
        let rows: Vec<(Uuid, bool, bool)> = sqlx::query_as(
            "SELECT owner_group_id, \
                    n_xact IS NOT DISTINCT FROM pg_current_xact_id(), \
                    left_xact IS NOT DISTINCT FROM pg_current_xact_id() \
               FROM readable_set_epochs",
        )
        .fetch_all(&mut *conn)
        .await
        .context("reading readable_set_epochs")?;
        Ok(Some(Self {
            rows: rows.into_iter().map(|(g, n, l)| (g, (n, l))).collect(),
            ..Self::default()
        }))
    }

    /// A claim's `(visibility, owner)` changed in one statement: the
    /// statement trigger keys a claim by world when it is public, else by its
    /// owner, and bumps only when that key changes.
    pub fn claim(&mut self, old: (&str, Uuid), new: (&str, Uuid)) {
        let key = |(v, o): (&str, Uuid)| if v == "public" { WORLD_GROUP } else { o };
        let (ok, nk) = (key(old), key(new));
        if ok == nk {
            return;
        }
        self.changed.extend([ok, nk]);
        if new.0 != "public" {
            self.left.insert(ok);
        }
    }

    /// One row of `table` went from `old` to `new` in one statement. Only
    /// `edges` and `evidence` carry the row trigger; it compares whole
    /// signatures (the visibility, and the owner and co-owner when not public).
    pub fn row(&mut self, table: &str, old: &Tenancy, new: &Tenancy) {
        if table != "edges" && table != "evidence" {
            return;
        }
        let keys = |t: &Tenancy| -> Vec<Uuid> {
            if t.visibility == "public" {
                vec![WORLD_GROUP]
            } else {
                std::iter::once(t.owner).chain(t.co_owner).collect()
            }
        };
        let sig = |t: &Tenancy| {
            if t.visibility == "public" {
                (t.visibility.clone(), None, None)
            } else {
                (t.visibility.clone(), Some(t.owner), t.co_owner)
            }
        };
        if sig(old) == sig(new) {
            return;
        }
        let old_keys = keys(old);
        self.changed
            .extend(old_keys.iter().copied().chain(keys(new)));
        if new.visibility != "public" {
            self.left.extend(old_keys);
        }
    }

    /// Add the epoch rows the recorded changes write to `expect`.
    ///
    /// # Errors
    /// The read of the keys' group kinds fails.
    pub async fn expect_into(
        &self,
        conn: &mut PgConnection,
        expect: &mut BTreeMap<String, (i64, i64, i64)>,
    ) -> anyhow::Result<()> {
        if self.changed.is_empty() {
            return Ok(());
        }
        let keys: Vec<Uuid> = self.changed.iter().copied().collect();
        let maps: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM groups WHERE id = ANY($1) AND kind IN ('world', 'team', 'community')",
        )
        .bind(&keys)
        .fetch_all(&mut *conn)
        .await
        .context("reading the kinds of the groups whose epochs moved")?;
        let (mut ins, mut upd) = (0i64, 0i64);
        for k in &maps {
            let row = self.rows.get(k);
            match row {
                None => ins += 1,
                Some((false, _)) => upd += 1,
                Some((true, _)) => {}
            }
            if self.left.contains(k) && !row.is_some_and(|r| r.1) {
                upd += 1;
            }
        }
        if (ins, upd) != (0, 0) {
            let e = expect.entry(EPOCHS_TABLE.into()).or_default();
            e.0 += ins;
            e.1 += upd;
        }
        Ok(())
    }
}

/// Refuse up front, before any manifest or write, when this connection cannot
/// switch `session_user` to `epigraph_app` — the readability check inside
/// every batch depends on it, and a run that could only discover that in its
/// first batch would already have created its manifest.
///
/// # Errors
/// The switch is refused.
pub async fn probe_session_switch(conn: &mut PgConnection) -> anyhow::Result<()> {
    let mut tx = sqlx::Connection::begin(&mut *conn).await?;
    let r = sqlx::query("SET LOCAL SESSION AUTHORIZATION epigraph_app")
        .execute(&mut *tx)
        .await;
    tx.rollback().await?;
    r.map(|_| ()).context(
        "this connection cannot SET SESSION AUTHORIZATION epigraph_app, which every batch needs \
         to check that no row became less readable to an unstamped application session. Use a \
         maintenance DSN whose login may switch session_user (a superuser); refusing before \
         writing anything",
    )
}

/// The keys an UNSTAMPED `epigraph_app` session can read among `claims` and
/// the attached rows, measured by switching `session_user` to `epigraph_app`
/// with `SET LOCAL SESSION AUTHORIZATION` for the duration of the reads.
///
/// `SET LOCAL ROLE` would be vacuous: `epigraph_bypass()` reads
/// `session_user`, which `SET ROLE` leaves as the maintenance login. The switch
/// requires the connecting role to be a superuser; if it is refused the whole
/// batch fails closed.
///
/// # Errors
/// The session switch is refused, or a read fails.
pub async fn app_readable(
    conn: &mut PgConnection,
    specs: &[TableSpec],
    claims: &[Uuid],
    attached: &BTreeSet<RowKey>,
) -> anyhow::Result<BTreeSet<RowKey>> {
    app_readable_as(conn, specs, claims, attached, &[]).await
}

/// [`app_readable`] for an `epigraph_app` session whose read set
/// (`epigraph.group_ids`, which the tenancy policies read) is exactly
/// `groups`: what a member of those groups, and of no other, can read. Empty
/// `groups` is the unstamped session.
///
/// # Errors
/// The session switch is refused, or a read fails.
pub async fn app_readable_as(
    conn: &mut PgConnection,
    specs: &[TableSpec],
    claims: &[Uuid],
    attached: &BTreeSet<RowKey>,
    groups: &[Uuid],
) -> anyhow::Result<BTreeSet<RowKey>> {
    sqlx::query("SET LOCAL SESSION AUTHORIZATION epigraph_app")
        .execute(&mut *conn)
        .await
        .context(
            "SET LOCAL SESSION AUTHORIZATION epigraph_app was refused. The post-state check \
             that no row became less readable needs a connection that may switch session_user \
             (a superuser login); refusing to write without it",
        )?;
    let result = app_readable_inner(conn, specs, claims, attached, groups).await;
    let reset = sqlx::query("SET LOCAL SESSION AUTHORIZATION DEFAULT")
        .execute(&mut *conn)
        .await;
    // The read's own error is the informative one; a failed read aborts the
    // transaction, and the reset then fails only because of it.
    let out = result?;
    reset?;
    Ok(out)
}

async fn app_readable_inner(
    conn: &mut PgConnection,
    specs: &[TableSpec],
    claims: &[Uuid],
    attached: &BTreeSet<RowKey>,
    groups: &[Uuid],
) -> anyhow::Result<BTreeSet<RowKey>> {
    let read_set = groups
        .iter()
        .map(Uuid::to_string)
        .collect::<Vec<_>>()
        .join(",");
    sqlx::query(
        "SELECT set_config('epigraph.group_ids', $1, true), \
                set_config('epigraph.writable_group_ids', '', true), \
                set_config('epigraph.principal_id', '', true), \
                set_config('epigraph.elevation_id', '', true), \
                set_config('epigraph.family_id', '', true)",
    )
    .bind(read_set)
    .execute(&mut *conn)
    .await?;
    let bypass: bool = sqlx::query_scalar("SELECT public.epigraph_bypass()")
        .fetch_one(&mut *conn)
        .await?;
    if bypass {
        bail!(
            "epigraph_app reports epigraph_bypass() = true; the readability check would be vacuous"
        );
    }
    let mut out = BTreeSet::new();
    for s in specs {
        let ids_of_table: Vec<Uuid> = attached
            .iter()
            .filter(|(t, _)| *t == s.name)
            .filter_map(|(_, pk)| Uuid::parse_str(pk).ok())
            .collect();
        let sql = match s.kind {
            Kind::Claims => "SELECT c.id::text FROM claims c WHERE c.id = ANY($1)".to_string(),
            Kind::Derived => format!(
                "SELECT {} FROM \"{}\" t WHERE t.claim_id = ANY($1)",
                s.pk_expr("t"),
                s.name
            ),
            Kind::Edges => format!(
                "SELECT {} FROM \"{}\" t WHERE t.id = ANY($1)",
                s.pk_expr("t"),
                s.name
            ),
        };
        let bind: &[Uuid] = match s.kind {
            Kind::Claims | Kind::Derived => claims,
            Kind::Edges => &ids_of_table,
        };
        let rows: Vec<String> = sqlx::query_scalar(&sql)
            .bind(bind)
            .fetch_all(&mut *conn)
            .await
            .with_context(|| format!("reading {} as epigraph_app", s.name))?;
        for pk in rows {
            let key = (s.name.clone(), pk);
            if s.kind == Kind::Claims || attached.contains(&key) {
                out.insert(key);
            }
        }
    }
    Ok(out)
}

/// Whether a writer counts as the operator's for `--derived keep-writer`: the
/// operator itself, or an agent whose `operator_links` row (retired or not)
/// names the operator.
///
/// # Errors
/// The query fails.
pub async fn writer_is_linked(
    conn: &mut PgConnection,
    cache: &mut BTreeMap<Uuid, bool>,
    writer: Uuid,
    operator: Uuid,
) -> anyhow::Result<bool> {
    if writer == operator {
        return Ok(true);
    }
    if let Some(v) = cache.get(&writer) {
        return Ok(*v);
    }
    let linked = super::operator_of_author(conn, writer).await? == Some(operator);
    cache.insert(writer, linked);
    Ok(linked)
}

/// Which evidence-bearing tables exist among the specs; used by callers that
/// only care about one table.
#[must_use]
pub fn spec<'a>(specs: &'a [TableSpec], name: &str) -> Option<&'a TableSpec> {
    specs.iter().find(|s| s.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_072_literal() {
        let src = "DECLARE t text; expected bigint; actual bigint;\n\
                   derived text[] := ARRAY[\n  'triples','entity_mentions',\n  'claim_versions'];\n\
                   BEGIN";
        assert_eq!(
            parse_derived_array(src).unwrap(),
            vec!["triples", "entity_mentions", "claim_versions"]
        );
    }

    #[test]
    fn the_runtime_origin_author_is_the_macros_sql() {
        assert_eq!(origin_author_sql("c.id"), origin_author_of!("c.id"));
        assert_eq!(
            origin_author_sql("e.source_id"),
            origin_author_of!("e.source_id")
        );
    }

    #[test]
    fn refuses_a_non_identifier() {
        let src = "derived text[] := ARRAY['ok','bad name'];";
        assert!(parse_derived_array(src).is_err());
        assert!(parse_derived_array("no literal here").is_err());
    }

    #[test]
    fn composite_ids_round_trip() {
        let s = TableSpec {
            name: "claim_frames".into(),
            pk: vec!["claim_id".into(), "frame_id".into()],
            writer: None,
            kind: Kind::Derived,
            writer_owned: false,
        };
        let pk = "a1,b2";
        let j = s.id_json(pk);
        assert_eq!(j, json!({"claim_id": "a1", "frame_id": "b2"}));
        assert_eq!(s.pk_from_json(&j).unwrap(), pk);
        assert!(s.pk_from_json(&json!("a1")).is_err());
    }
}
