//! External identities (backlog `16f30831`, native-research-structure K9):
//! resolve an external id (`doi:10.1/x`, `orcid:0000-...`, a remote
//! EpiGraph id) to the records that declare it, and import a claim under an
//! external identity with the K9 semantics.
//!
//! # Where the identity lives
//!
//! A record declares its identities in `properties.external`, an array of
//! `{scheme, id, version?}`. Migration 423 keeps `external_identifiers` equal
//! to those arrays by trigger and holds the unique index: one CURRENT record
//! per `(record_group_id, scheme, external_id)`. A retired record keeps its
//! row with `is_current = false`, which is the identity's lineage.
//!
//! # What a viewer cannot read is absent
//!
//! [`ExternalIdentityRepository::resolve`] joins each crosswalk row back to
//! its record and splices that table's own visibility rule, and 423's row
//! policy on the crosswalk asks the record's table the same question under
//! row security. An identity naming only records the viewer cannot read
//! resolves to no match, exactly like one nobody declared.
//!
//! # One identity, one key
//!
//! A scheme is lower-cased. An id is kept as written, except a DOI: DOI names
//! are case-insensitive, so [`ExternalRef::new`] and migration 493's trigger
//! both key them on their ASCII-lower-cased form. `properties.external` keeps
//! the source's spelling on a record written by anyone else.
//!
//! # Import semantics
//!
//! For every kind, the same identity with the same content is a no-op and a
//! new identity inserts. Changed content depends on what the kind can do:
//!
//! | kind | changed content |
//! |---|---|
//! | claim ([`ExternalIdentityRepository::import_claim_conn`]) | supersedes: `supersedes` lineage, the successor inherits the identities |
//! | edge ([`ExternalIdentityRepository::import_edge_conn`]) | the edge is retracted and a new one written with its identities; the retired crosswalk row is the lineage |
//! | paper ([`ExternalIdentityRepository::import_paper_conn`]) | reported, nothing written: a stored title or journal is corrected by the maintenance path only |
//!
//! Content that a RETIRED holder of the identity already had (a withdrawn
//! record, or a source that went back to an earlier version) is refused for
//! claims and edges: an import never revives a retired record, nor writes its
//! content again under the same identity. Three consequences for an adapter:
//!
//! * a claim two sources declare is one record. When one source changes, the
//!   successor carries both identities, and the other source's unchanged text
//!   is then a retired record's: refused until that source changes too;
//! * after a supersession made here (not by an import) the source's old text
//!   is refused, and a changed one is a new claim beside the local successor,
//!   with no lineage between them unless the successor declares the identity;
//! * after a merge the merged-away texts are refused.
//!
//! # A text another group already published
//!
//! The first import of a text that is another owner group's public claim is
//! answered with that claim ([`ExternalImport::Undeclared`]), as a link or a
//! document stored without the identity is. The claim keeps its owner, its
//! author and its identities; what the import adds is its writer's own record
//! of the re-assertion. A text another group keeps private is hidden from the
//! importer by row security, so the import runs as if nobody had it.
//!
//! # One import per transaction
//!
//! An import takes one identity lock and holds it until its transaction ends.
//! Two transactions that import the same identities in opposite order can
//! therefore deadlock: Postgres ends one of them with `40P01`, and nothing of
//! it is stored. Commit after each import, or sort a batch by owner group,
//! scheme and id. Batches whose claims share text also wait on each other's
//! claim rows, so retry a `40P01` in any case.

use serde::Serialize;
use sqlx::{Acquire, FromRow};
use uuid::Uuid;

use crate::errors::{DbError, RefusalKind};
use crate::repos::candidate_state::write_sees_sql;
use crate::repos::claim::{
    not_sealed_sql, refuse_sealed_edit_conn, ClaimRepository, SupersedeActor,
};
use crate::repos::edge::{
    lock_link_endpoints, EdgeRepository, EdgeWithdrawal, EDGE_IN_FORCE,
    EDGE_RETRACT_DEFERRAL_REASON,
};
use crate::repos::edge_signature::EdgeSigningKey;
use crate::repos::group_membership::GroupMembershipRepository;
use crate::repos::paper::{
    canonical_document_key, is_placeholder_document_key, PaperRepository, StoredPaper,
};
use epigraph_core::edge::relationships::{
    canonical_relationship, is_symmetric_claim_relationship, relationship_spellings,
};
use epigraph_core::{Claim, ClaimId, TenancyDecl};
use epigraph_crypto::ContentHasher;

/// Longest external id, in characters (423's `external_identifiers_id_shape`).
pub const MAX_EXTERNAL_ID_CHARS: usize = 2048;

/// Longest version, in characters (423's `external_identifiers_version_shape`).
pub const MAX_EXTERNAL_VERSION_CHARS: usize = 256;

/// The one scheme whose ids are case-insensitive (migration 493).
const DOI_SCHEME: &str = "doi";

/// One external identity, normalised as the crosswalk's trigger stores it
/// (423, 493): the scheme lower-cased and trimmed, the id and version trimmed,
/// a `doi` id lower-cased (ASCII letters), an empty version absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExternalRef {
    pub scheme: String,
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

impl ExternalRef {
    /// The normalised identity, or `None` when it is not one 423 would store:
    /// a scheme that is not a letter followed by up to 63 of `[a-z0-9+.-]`, an
    /// id outside 1 to [`MAX_EXTERNAL_ID_CHARS`] characters, a version over
    /// [`MAX_EXTERNAL_VERSION_CHARS`].
    #[must_use]
    pub fn new(scheme: &str, id: &str, version: Option<&str>) -> Option<Self> {
        // `trim_matches(' ')`, not `trim()`: SQL's `btrim` strips spaces
        // only, and both sides must store and look up the same string.
        let scheme = scheme.trim_matches(' ').to_ascii_lowercase();
        let mut id = id.trim_matches(' ').to_string();
        if scheme == DOI_SCHEME {
            // ASCII only, as 493's `lower(.. COLLATE "C")`.
            id.make_ascii_lowercase();
        }
        let version = version
            .map(|v| v.trim_matches(' '))
            .filter(|v| !v.is_empty())
            .map(str::to_string);
        if !scheme_is_valid(&scheme)
            || id.is_empty()
            || id.chars().count() > MAX_EXTERNAL_ID_CHARS
            || version
                .as_ref()
                .is_some_and(|v| v.chars().count() > MAX_EXTERNAL_VERSION_CHARS)
        {
            return None;
        }
        Some(Self {
            scheme,
            id,
            version,
        })
    }

    /// The `properties.external` entry for this identity.
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        let mut entry = serde_json::json!({ "scheme": self.scheme, "id": self.id });
        if let Some(v) = &self.version {
            entry["version"] = serde_json::Value::String(v.clone());
        }
        entry
    }
}

/// 423's `^[a-z][a-z0-9+.-]{0,63}$`, on an already lower-cased scheme.
fn scheme_is_valid(scheme: &str) -> bool {
    let mut chars = scheme.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase())
        && scheme.len() <= 64
        && chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '+' | '.' | '-'))
}

/// One record an external identity names.
#[derive(Debug, Clone, FromRow, PartialEq, Eq, Serialize)]
pub struct ExternalIdMatch {
    /// `claim`, `edge` or `paper`.
    pub kind: String,
    pub id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The record is the identity's current holder in its owner group (a
    /// retired record keeps its row as lineage).
    pub is_current: bool,
}

/// What [`ExternalIdentityRepository::import_claim_conn`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalImport {
    /// The identity's current claim already has this content: nothing written.
    Unchanged { claim_id: Uuid },
    /// The content changed: `old` is retired into `new`, which carries the
    /// identity. The caller runs the administrative edge cascade
    /// (`ClaimRepository::migrate_superseded_edges_conn`) as every
    /// request-path supersession does.
    Superseded { old: Uuid, new: Uuid },
    /// The identity was new: `claim_id` now carries it (`created` false when
    /// the owner group already had a claim with this content).
    Inserted { claim_id: Uuid, created: bool },
    /// The content is already the public claim `claim_id` of another owner
    /// group. That claim is not changed and does not declare the identity: an
    /// identity is declared by a claim's own group. A public import records
    /// that its actor's source states the claim too, as the actor's
    /// `CORROBORATED` edge naming the identity (`source_identity`), once per
    /// identity. An import kept to a group writes nothing, because that edge
    /// is public.
    ///
    /// The identity keeps no record in the owner group asked for, so a later
    /// import with other content is a first import, with no lineage to
    /// `claim_id`; and one with this content is refused as retired content
    /// once the other group has retired its claim.
    Undeclared { claim_id: Uuid },
}

/// One claim import: the identity, the record as the source now states it,
/// and who writes it.
pub struct ClaimImport<'a> {
    pub external: &'a ExternalRef,
    /// The claim as the source states it now. Its content decides no-op
    /// versus supersede; its other fields are used only when it is inserted.
    pub claim: &'a Claim,
    /// Must be [`TenancyDecl::Declared`]: its owner group is the scope the
    /// identity is unique in, so it is never defaulted here.
    pub decl: TenancyDecl,
    pub signer_id: Option<Uuid>,
    pub actor: SupersedeActor,
    /// The supersession's reason when the content changed.
    pub reason: &'a str,
}

/// The claim -> claim relationships an import may write, in their stored
/// spelling: what a source record can state about two statements. Structure
/// (document order, decomposition, workflow plans), identity and lineage links
/// and authorship are written by their own acts, never by an import.
pub const IMPORTABLE_EDGE_RELATIONSHIPS: &[&str] = &[
    "supports",
    "refutes",
    "contradicts",
    "corroborates",
    "relates_to",
    "elaborates",
    "generalizes",
    "specializes",
    "refines",
    "cites",
    "qualifies",
];

/// One claim -> claim edge import: the identity and the edge as the source
/// now states it.
pub struct EdgeImport<'a> {
    pub external: &'a ExternalRef,
    pub source_claim: Uuid,
    pub target_claim: Uuid,
    /// One of [`IMPORTABLE_EDGE_RELATIONSHIPS`] (the case-folded ones in any
    /// case).
    pub relationship: &'a str,
    /// The edge's other properties, a JSON object. Not `external`, which is
    /// written from the identity.
    pub properties: Option<&'a serde_json::Value>,
    /// The scope the identity is unique in. An edge's owner group is derived
    /// by the database from its ends and its writer, so this is checked
    /// against the stored edge, never written.
    pub owner_group_id: Uuid,
}

/// What [`ExternalIdentityRepository::import_edge_conn`] did.
///
/// The import writes edges and nothing that follows them. The caller owes, in
/// the same transaction: for a new edge (`Inserted`, `Superseded::new`) the
/// compound-contradiction guard before the call, and the belief wiring and the
/// event after it; for a retracted one (`Superseded::old`,
/// `Undeclared::retracted`) the event and the provenance row that an edge
/// deletion records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalEdgeImport {
    /// The identity's edge already states this: nothing written.
    Unchanged { edge_id: Uuid },
    /// The source changed: `old` is retracted, `new` carries its identities.
    Superseded { old: Uuid, new: Uuid },
    /// The identity was new: `edge_id` carries it.
    Inserted { edge_id: Uuid },
    /// This link is already in force as `edge_id`, which does not declare the
    /// identity. No edge is written: a second one would state one fact twice.
    /// When the identity's own edge stated something else, that edge is
    /// `retracted`; the identity then has no current record, and the next
    /// import writes nothing (`retracted` is `None`) for as long as `edge_id`
    /// is in force.
    ///
    /// Any other identity that edge declared loses its current record too. The
    /// answer names only the edge: `properties.external` on `retracted` lists
    /// them. An unchanged import under one of them is refused as retired
    /// content until its source changes.
    Undeclared {
        edge_id: Uuid,
        retracted: Option<Uuid>,
    },
}

/// One paper import: the identity and the bibliographic record as the source
/// now states it.
pub struct PaperImport<'a> {
    pub external: &'a ExternalRef,
    /// The document key `papers.doi` holds (a DOI, or the ingest's own key),
    /// as the source writes it. Separate from the identity: a paper can be
    /// imported under a scheme that is no DOI.
    pub document_key: &'a str,
    pub title: Option<&'a str>,
    pub journal: Option<&'a str>,
    /// Must be [`TenancyDecl::Declared`], as for a claim.
    pub decl: TenancyDecl,
}

/// What [`ExternalIdentityRepository::import_paper_conn`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalPaperImport {
    /// The identity's paper already holds everything the source states.
    Unchanged { paper_id: Uuid },
    /// A title or journal the paper lacked was filled in.
    Filled { paper_id: Uuid },
    /// The paper lacks a title or journal the source states, and its owner
    /// group is not one the caller writes. Nothing written.
    NotFilled { paper_id: Uuid },
    /// The source states another title, journal or document key than the
    /// paper holds. Nothing written: a paper has no successor, and a stored
    /// value is corrected by the maintenance path only.
    Changed { paper_id: Uuid },
    /// The identity and the document were new: `paper_id` carries the identity.
    Inserted { paper_id: Uuid },
    /// The document is already stored as `paper_id`, which does not declare
    /// the identity. Nothing written: an ingest's session declares a paper's
    /// identity only when it creates the paper.
    Undeclared { paper_id: Uuid },
}

/// A record of an identity, seen by an edge import: `(kind, id, is_current,
/// states what the source states now, properties.external)`; the last two are
/// absent for a record that is no edge the session reads.
type IdentityRecord = (String, Uuid, bool, Option<bool>, Option<serde_json::Value>);

/// A paper's compared fields: `(id, doi, title, journal, declares)`.
type StoredPaperFields = (Uuid, String, Option<String>, Option<String>, bool);

pub struct ExternalIdentityRepository;

impl ExternalIdentityRepository {
    /// The records `viewer` may read that declare `external`, current
    /// holders first, then by kind and id, at most `limit` of them. An
    /// identity can name several records: one current record per owner
    /// group, and the retired records of its lineage.
    ///
    /// # Errors
    /// Returns [`DbError`] when the query fails.
    pub async fn resolve<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        external: &ExternalRef,
        limit: i64,
    ) -> Result<Vec<ExternalIdMatch>, DbError> {
        let sql = viewer.splice(
            "SELECT kind, id, version, is_current FROM ( \
                 SELECT x.record_kind AS kind, x.record_id AS id, x.version, x.is_current \
                 FROM external_identifiers x JOIN claims c ON c.id = x.record_id \
                 WHERE x.record_kind = 'claim' AND x.scheme = $1 AND x.external_id = $2 \
                   /* {VISIBILITY:c} */ \
                 UNION ALL \
                 SELECT x.record_kind, x.record_id, x.version, x.is_current \
                 FROM external_identifiers x JOIN edges e ON e.id = x.record_id \
                 WHERE x.record_kind = 'edge' AND x.scheme = $1 AND x.external_id = $2 \
                   /* {EDGE_VISIBILITY:e} */ \
                 UNION ALL \
                 SELECT x.record_kind, x.record_id, x.version, x.is_current \
                 FROM external_identifiers x JOIN papers p ON p.id = x.record_id \
                 WHERE x.record_kind = 'paper' AND x.scheme = $1 AND x.external_id = $2 \
                   /* {VISIBILITY:p} */ \
             ) m \
             ORDER BY is_current DESC, kind, id \
             LIMIT $3",
            4,
        );
        let mut q = sqlx::query_as::<_, ExternalIdMatch>(&sql)
            .bind(&external.scheme)
            .bind(&external.id)
            .bind(limit);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// Import `import.claim` under `import.external` in the declared owner
    /// group, on the caller's stamped transaction (the database decides write
    /// authority, as for any claim write). The K9 semantics:
    ///
    /// * the identity's current record in the owner group has the same
    ///   content (`blake3(content)`): [`ExternalImport::Unchanged`], nothing
    ///   written (a changed `version` alone is not a change of content);
    /// * it has other content: the record is superseded
    ///   ([`ClaimRepository::supersede_act_conn`]: retired, with a
    ///   `supersedes` edge to its successor), and the successor carries every
    ///   identity the retired record declared, this one at its new version;
    /// * no current record: the claim is created
    ///   ([`ClaimRepository::create_signed_reporting_conn`]) and declares the
    ///   identity. When its content is already another owner group's public
    ///   claim, that claim is the answer ([`ExternalImport::Undeclared`]).
    ///
    /// Before either write, content that a retired claim of this identity in
    /// the owner group already had is refused: the source went back to an
    /// earlier version, or its record was withdrawn here.
    ///
    /// Concurrent imports of one identity in one owner group serialize on a
    /// transaction-scoped advisory lock, so two first imports insert once.
    ///
    /// # Errors
    /// * [`DbError::InvalidData`] when `decl` is not declared, when the
    ///   identity's current record in the owner group is not a claim, when
    ///   the content is that of a retired claim (one of this identity, or, for
    ///   a new identity, any the content dedup finds: a withdrawn or superseded
    ///   record is not revived by a re-import), or when the claim's content
    ///   is a claim another owner group keeps to itself and the session reads
    ///   (the identity would be keyed where the caller did not ask);
    /// * [`DbError::Refused`] of kind `Authority` when the session may not write
    ///   in the owner group, whatever that group or any other holds;
    /// * [`DbError::Refused`] of kind `State` when the identity's record was
    ///   retired while this import waited for it, as when a second identity of
    ///   the same claim is imported at the same time. A repeat starts from what
    ///   the other write left and can succeed;
    /// * whatever the claim writes return (a refused write, a unique
    ///   violation from 423 when the owner group's holder is hidden from the
    ///   caller).
    ///
    /// `viewer` is the principal the transaction is stamped for: the
    /// identity's declaration onto the written claim is an `UPDATE` of
    /// `claims` gated on its writable set (`splice_write`), not by id alone.
    pub async fn import_claim_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        key: Option<EdgeSigningKey<'_>>,
        import: ClaimImport<'_>,
    ) -> Result<ExternalImport, DbError> {
        let TenancyDecl::Declared { owner_group_id, .. } = import.decl else {
            return Err(undeclared_scope());
        };
        // Asked first: what the lookups below find must not decide the answer
        // to a caller who may not write there.
        if !GroupMembershipRepository::session_admits_group_write_conn(&mut *conn, owner_group_id)
            .await?
        {
            return Err(DbError::Refused {
                kind: RefusalKind::Authority,
                message: "this session may not write in the owner group the import names; \
                          nothing was looked up or written"
                    .to_string(),
            });
        }
        let ext = import.external;
        lock_identity(&mut *conn, owner_group_id, ext).await?;

        let holder: Option<(String, Uuid, Option<Vec<u8>>)> = sqlx::query_as(
            r#"-- VISIBILITY-EXEMPT: WRITE path. The caller's stamped transaction; 423's row policy and claims' row security hide a holder the caller cannot read, and this read only decides the import it guards.
             SELECT x.record_kind, x.record_id, c.content_hash
               FROM external_identifiers x
               LEFT JOIN claims c ON x.record_kind = 'claim' AND c.id = x.record_id
              WHERE x.record_group_id = $1 AND x.scheme = $2 AND x.external_id = $3
                AND x.is_current"#,
        )
        .bind(owner_group_id)
        .bind(&ext.scheme)
        .bind(&ext.id)
        .fetch_optional(&mut *conn)
        .await?;

        let entry = serde_json::Value::Array(vec![ext.to_json()]);
        let hash = ContentHasher::hash(import.claim.content.as_bytes());
        match &holder {
            Some((kind, _, _)) if kind != "claim" => {
                return Err(held_by_another_kind(ext, kind, "claim"))
            }
            Some((_, id, stored)) if stored.as_deref() == Some(hash.as_slice()) => {
                return Ok(ExternalImport::Unchanged { claim_id: *id });
            }
            _ => {}
        }
        let retired: bool = sqlx::query_scalar(
            r#"-- VISIBILITY-EXEMPT: WRITE path, as the holder read above.
             SELECT EXISTS (SELECT 1 FROM external_identifiers x
                              JOIN claims c ON c.id = x.record_id
                             WHERE x.record_kind = 'claim' AND NOT x.is_current
                               AND x.record_group_id = $1 AND x.scheme = $2
                               AND x.external_id = $3 AND c.content_hash = $4)"#,
        )
        .bind(owner_group_id)
        .bind(&ext.scheme)
        .bind(&ext.id)
        .bind(hash.as_slice())
        .fetch_one(&mut *conn)
        .await?;
        if retired {
            return Err(retired_content(ext, "claim"));
        }
        match holder {
            Some((_, old, _)) => {
                // A savepoint of its own: a refusal can come after the act has
                // retired the claim itself, and that must not be read below as
                // another write's doing.
                let mut act = conn.begin().await?;
                let done = ClaimRepository::supersede_act_conn(
                    &mut act,
                    key,
                    ClaimId::from_uuid(old),
                    &import.claim.content,
                    import.claim.truth_value,
                    import.reason,
                    import.actor,
                )
                .await;
                let (new, old) = match done {
                    Ok(ids) => {
                        act.commit().await?;
                        ids
                    }
                    Err(refusal @ DbError::Refused { .. }) => {
                        // The holder was current when it was read above, so
                        // with this act undone a retired one lost a race. The
                        // refusal is then final for that claim, not for this
                        // identity. When it cannot be told, the refusal is
                        // still the answer.
                        if act.rollback().await.is_err() {
                            return Err(refusal);
                        }
                        let still_current: Result<Option<bool>, _> = sqlx::query_scalar(
                            r#"-- VISIBILITY-EXEMPT: WRITE path. Classifies the refusal of the import's own supersession, on the caller's stamped transaction.
                             SELECT is_current FROM claims WHERE id = $1"#,
                        )
                        .bind(old)
                        .fetch_optional(&mut *conn)
                        .await;
                        return Err(match still_current {
                            Ok(Some(false)) => replaced_meanwhile(ext),
                            _ => refusal,
                        });
                    }
                    Err(other) => return Err(other),
                };
                Self::declare_conn(&mut *conn, viewer, new, old, ext, &entry).await?;
                Ok(ExternalImport::Superseded { old, new })
            }
            None => {
                let (row, created) = ClaimRepository::create_signed_reporting_conn(
                    &mut *conn,
                    import.claim,
                    import.decl,
                    import.signer_id,
                    None,
                )
                .await?;
                let id: Uuid = row.id.into();
                // The content dedup can answer a claim that another import is
                // retiring; the lock waits for it, and the read below then
                // sees how it ended.
                lock_claims(&mut *conn, [id, id]).await?;
                let row: Option<(Option<Uuid>, bool, bool)> = sqlx::query_as(
                    r#"-- VISIBILITY-EXEMPT: WRITE path. Reads back the row this import just created or deduplicated onto, on the caller's stamped transaction.
                     SELECT owner_group_id, is_current, visibility = 'public'
                       FROM claims WHERE id = $1"#,
                )
                .bind(id)
                .fetch_optional(&mut *conn)
                .await?;
                let (owner, current, public) = row.unwrap_or((None, false, false));
                // The content dedup matches retired rows too. Declaring the
                // identity there would leave it with no current holder, and
                // every later import would deduplicate onto the same retired
                // row again, never reaching the no-op.
                if !current {
                    return Err(DbError::InvalidData {
                        reason: format!(
                            "this content exists only as a retired claim, so importing it \
                             under {}:{} would give the identity no current holder; import \
                             it with the source's current content",
                            ext.scheme, ext.id
                        ),
                    });
                }
                if owner != Some(owner_group_id) {
                    if created || !public {
                        return Err(DbError::InvalidData {
                            reason: "the claim with this content belongs to another owner \
                                     group; import it there or with other content"
                                .to_string(),
                        });
                    }
                    if import.decl.visibility_bind() == Some("public") {
                        record_reassertion(&mut *conn, viewer, key, import.actor.agent, id, ext)
                            .await?;
                    }
                    return Ok(ExternalImport::Undeclared { claim_id: id });
                }
                Self::declare_conn(&mut *conn, viewer, id, id, ext, &entry).await?;
                Ok(ExternalImport::Inserted {
                    claim_id: id,
                    created,
                })
            }
        }
    }

    /// Set `target`'s `properties.external` to `source`'s identities with
    /// `ext` replaced by (or appended as) `entry`. 423's trigger indexes the
    /// result in the same statement. The `UPDATE` touches `target` only when
    /// `viewer` may write it (`{WRITABLE:t}`), so a target outside the
    /// viewer's writable set is `NotFound`, as a missing one is. A sealed
    /// target is refused ([`refuse_sealed_edit_conn`]).
    ///
    /// Both rows are locked first, by a statement of their own. Two imports
    /// that declare different identities on one claim hold different identity
    /// locks, and an `UPDATE` that waited for the row would re-read `t` but
    /// keep its first snapshot of `s`, dropping what the other one declared.
    async fn declare_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        target: Uuid,
        source: Uuid,
        ext: &ExternalRef,
        entry: &serde_json::Value,
    ) -> Result<(), DbError> {
        lock_claims(&mut *conn, [target, source]).await?;
        let sql = viewer.splice_write(
            &format!(r#"-- VISIBILITY-EXEMPT: WRITE path. Both rows are the import's own (the claim it wrote, or the record it retired into it), on the caller's stamped transaction.
             UPDATE claims t
                SET properties = jsonb_set(
                        COALESCE(t.properties, '{{}}'::jsonb), '{{external}}',
                        COALESCE((SELECT jsonb_agg(el)
                                    FROM jsonb_array_elements(
                                             CASE WHEN jsonb_typeof(s.properties -> 'external') = 'array'
                                                  THEN s.properties -> 'external'
                                                  ELSE '[]'::jsonb END) el
                                   WHERE NOT (lower(btrim(el ->> 'scheme')) = $3
                                              AND CASE WHEN $3 = 'doi'
                                                       THEN lower(btrim(el ->> 'id') COLLATE "C")
                                                       ELSE btrim(el ->> 'id') END = $4)),
                                 '[]'::jsonb) || $5::jsonb),
                    updated_at = NOW()
               FROM claims s
              WHERE t.id = $1 AND s.id = $2 AND {not_sealed} /* {{WRITABLE:t}} */"#,
                not_sealed = not_sealed_sql("t"),
            ),
            6,
        );
        let mut q = sqlx::query(&sql)
            .bind(target)
            .bind(source)
            .bind(&ext.scheme)
            .bind(&ext.id)
            .bind(entry);
        if let Some(w) = viewer.writable_bind() {
            q = q.bind(w);
        }
        let done = q.execute(&mut *conn).await?;
        if done.rows_affected() == 0 {
            refuse_sealed_edit_conn(&mut *conn, target).await?;
            return Err(DbError::NotFound {
                entity: "Claim".to_string(),
                id: target,
            });
        }
        Ok(())
    }

    /// Import a claim -> claim edge under `import.external` in the owner group
    /// `import.owner_group_id`, on the caller's stamped transaction:
    ///
    /// * the identity's current edge there has the same ends, relationship and
    ///   properties: [`ExternalEdgeImport::Unchanged`]. The ends of a symmetric
    ///   relationship are compared as a pair, and a changed `version` alone is
    ///   no change;
    /// * it states something else: it is retracted
    ///   ([`EdgeRepository::retract_by_id`], with the belief inputs keyed on
    ///   it withdrawn, as every edge retraction does) and a new edge is written
    ///   carrying every identity it declared, this one at its new version;
    /// * no current edge: the edge is created and declares the identity.
    ///
    /// When the link the source states is already in force as an edge that does
    /// not hold the identity, no edge is written
    /// ([`ExternalEdgeImport::Undeclared`]); an edge of the identity that
    /// states something else is retracted all the same.
    ///
    /// The caller owns what follows on the other link paths: for a new edge
    /// the compound-contradiction guard before, the belief wiring and the
    /// event after; for a retracted edge the event and the provenance row of
    /// an edge deletion. On an error it rolls its transaction back.
    ///
    /// # Errors
    /// * [`DbError::NotFound`] for an end `viewer` may not read, exactly as for
    ///   one that does not exist;
    /// * [`DbError::InvalidData`] for a relationship outside
    ///   [`IMPORTABLE_EDGE_RELATIONSHIPS`], a self-loop, properties that are no
    ///   object or carry `external` or a reserved key, an identity whose
    ///   current record is no edge, content a retired edge of this identity
    ///   already had, or an edge the database placed in another owner group;
    /// * whatever the edge writes return.
    pub async fn import_edge_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        key: Option<EdgeSigningKey<'_>>,
        import: EdgeImport<'_>,
    ) -> Result<ExternalEdgeImport, DbError> {
        let ext = import.external;
        let relationship = canonical_relationship(import.relationship);
        let content = import
            .properties
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));
        if let Some(reason) = edge_import_refusal(&import, relationship, &content) {
            return Err(DbError::InvalidData { reason });
        }
        let (source, target) = (import.source_claim, import.target_claim);
        let symmetric = is_symmetric_claim_relationship(relationship);

        let sql = viewer.splice(
            "SELECT c.id FROM claims c WHERE c.id = ANY($1) /* {VISIBILITY:c} */",
            2,
        );
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql).bind(vec![source, target]);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let readable = q.fetch_all(&mut *conn).await?;
        if let Some(missing) = [source, target].into_iter().find(|e| !readable.contains(e)) {
            return Err(DbError::NotFound {
                entity: "Claim".to_string(),
                id: missing,
            });
        }

        lock_identity(&mut *conn, import.owner_group_id, ext).await?;
        // The link lock before any edge row, the order a supersession's edge
        // cascade takes them in. The reads below then see what a cascade that
        // was moving this identity's edge left.
        lock_link_endpoints(&mut *conn, (source, "claim"), (target, "claim")).await?;

        // Every record of the identity in the owner group, the current one
        // first, and whether it states what the source states now.
        let rows: Vec<IdentityRecord> =
            sqlx::query_as(
                r#"-- VISIBILITY-EXEMPT: WRITE path. The caller's stamped transaction; 423's row policy and edges' row security hide what the caller cannot read, and this read only decides the import it guards.
                 SELECT x.record_kind, x.record_id, x.is_current,
                        e.source_type = 'claim' AND e.target_type = 'claim'
                          AND e.relationship = $4 AND (e.properties - 'external') = $7
                          AND ((e.source_id = $5 AND e.target_id = $6)
                               OR ($8 AND e.source_id = $6 AND e.target_id = $5)),
                        e.properties -> 'external'
                   FROM external_identifiers x
                   LEFT JOIN edges e ON x.record_kind = 'edge' AND e.id = x.record_id
                  WHERE x.record_group_id = $1 AND x.scheme = $2 AND x.external_id = $3
                  ORDER BY x.is_current DESC"#,
            )
            .bind(import.owner_group_id)
            .bind(&ext.scheme)
            .bind(&ext.id)
            .bind(relationship)
            .bind(source)
            .bind(target)
            .bind(&content)
            .bind(symmetric)
            .fetch_all(&mut *conn)
            .await?;
        let holder = rows.first().filter(|r| r.2);
        if let Some((kind, id, _, same, _)) = holder {
            if kind != "edge" {
                return Err(held_by_another_kind(ext, kind, "edge"));
            }
            if *same == Some(true) {
                return Ok(ExternalEdgeImport::Unchanged { edge_id: *id });
            }
        }
        if rows.iter().any(|r| !r.2 && r.3 == Some(true)) {
            return Err(retired_content(ext, "edge"));
        }
        let old = holder.map(|r| r.1);

        // Before the probe below can answer: whatever else is in force between
        // these claims, the source no longer states this edge.
        if let Some(old) = old {
            if !EdgeRepository::retract_by_id(&mut *conn, old).await? {
                return Err(DbError::NotFound {
                    entity: "edge".to_string(),
                    id: old,
                });
            }
            EdgeRepository::withdraw_edge_bbas_conn(
                &mut *conn,
                old,
                EdgeWithdrawal::Retracted,
                None,
                EDGE_RETRACT_DEFERRAL_REASON,
            )
            .await?;
        }

        let in_force: Option<(Uuid, bool)> = sqlx::query_as(&format!(
            "-- VISIBILITY-EXEMPT: WRITE path, the dedup probe of the edge writers.\n\
             SELECT e.id, e.candidate_state = 'candidate' FROM edges e \
              WHERE ((e.source_id = $1 AND e.target_id = $2) \
                     OR ($3 AND e.source_id = $2 AND e.target_id = $1)) \
                AND e.source_type = 'claim' AND e.target_type = 'claim' \
                AND e.relationship = ANY($4) AND {EDGE_IN_FORCE} \
                AND e.id IS DISTINCT FROM $5 AND {} \
              ORDER BY (e.candidate_state <> 'committed'), e.created_at, e.id LIMIT 1",
            write_sees_sql("e")
        ))
        .bind(source)
        .bind(target)
        .bind(symmetric)
        .bind(relationship_spellings(relationship))
        .bind(old)
        .fetch_optional(&mut *conn)
        .await?;
        if let Some((edge_id, waiting)) = in_force {
            // The caller rolls back, the retraction above included.
            if waiting {
                return Err(DbError::waiting_candidate("link", edge_id));
            }
            return Ok(ExternalEdgeImport::Undeclared {
                edge_id,
                retracted: old,
            });
        }

        // The identities go into the INSERT: the edge is attested over its
        // properties, so they are part of what is signed.
        let mut properties = content;
        properties["external"] = identities_with(holder.and_then(|r| r.4.as_ref()), ext);
        let (row, created) = if symmetric {
            EdgeRepository::create_symmetric_if_absent_row_signed_conn(
                &mut *conn,
                key,
                source,
                target,
                relationship,
                Some(properties),
                None,
                None,
            )
            .await?
        } else {
            EdgeRepository::create_if_not_exists_signed_conn(
                &mut *conn,
                key,
                source,
                "claim",
                target,
                "claim",
                relationship,
                Some(properties),
                None,
                None,
            )
            .await?
        };
        let new = row.id;
        let owner: Option<Uuid> = sqlx::query_scalar(
            r#"-- VISIBILITY-EXEMPT: WRITE path. Reads back the owner group the database gave the edge this import just wrote.
             SELECT owner_group_id FROM edges WHERE id = $1"#,
        )
        .bind(new)
        .fetch_optional(&mut *conn)
        .await?
        .flatten();
        if !created || owner != Some(import.owner_group_id) {
            return Err(DbError::InvalidData {
                reason: if created {
                    "the database places an edge between these claims in another owner group \
                     than the import names; import it there"
                } else {
                    "another writer linked these claims while this import ran; run it again"
                }
                .to_string(),
            });
        }
        Ok(match old {
            Some(old) => ExternalEdgeImport::Superseded { old, new },
            None => ExternalEdgeImport::Inserted { edge_id: new },
        })
    }

    /// Import a paper under `import.external` in the declared scope, on the
    /// caller's stamped transaction. The identity's paper there, else the
    /// scope's paper of `document_key`, is compared field by field with what
    /// the source states (a field the source leaves out is not compared); see
    /// [`ExternalPaperImport`] for each outcome. No stored value is replaced,
    /// and a missing one is filled only on a paper whose owner group `viewer`
    /// writes.
    ///
    /// A document key that is a DOI finds the scope's paper whatever letter
    /// case either is written in
    /// ([`PaperRepository::find_in_scope_ignoring_case`]).
    ///
    /// Two simultaneous first imports of one paper under different identities
    /// are not serialised here, and in different DOI letter case they can store
    /// two papers: a caller imports a source's papers one at a time.
    ///
    /// # Errors
    /// * [`DbError::InvalidData`] when `decl` is not declared, when the
    ///   document key is a placeholder, or when the identity's current record
    ///   in the owner group is no paper;
    /// * whatever [`PaperRepository::get_or_create_stored`] returns.
    pub async fn import_paper_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        import: PaperImport<'_>,
    ) -> Result<ExternalPaperImport, DbError> {
        let TenancyDecl::Declared { owner_group_id, .. } = import.decl else {
            return Err(undeclared_scope());
        };
        let ext = import.external;
        if is_placeholder_document_key(import.document_key) {
            return Err(DbError::InvalidData {
                reason: "a paper import names its document; the document key is empty or a \
                         placeholder"
                    .to_string(),
            });
        }
        lock_identity(&mut *conn, owner_group_id, ext).await?;

        let holder: Option<(String, Uuid)> = sqlx::query_as(
            r#"-- VISIBILITY-EXEMPT: WRITE path, as `import_claim_conn`'s holder read.
             SELECT record_kind, record_id FROM external_identifiers
              WHERE record_group_id = $1 AND scheme = $2 AND external_id = $3 AND is_current"#,
        )
        .bind(owner_group_id)
        .bind(&ext.scheme)
        .bind(&ext.id)
        .fetch_optional(&mut *conn)
        .await?;
        let found = match holder {
            Some((kind, _)) if kind != "paper" => {
                return Err(held_by_another_kind(ext, &kind, "paper"))
            }
            Some((_, id)) => Some(id),
            None => {
                let exact =
                    PaperRepository::find_in_scope(&mut *conn, import.document_key, import.decl)
                        .await?;
                match exact {
                    Some(id) => Some(id),
                    None => {
                        PaperRepository::find_in_scope_ignoring_case(
                            &mut *conn,
                            import.document_key,
                            import.decl,
                        )
                        .await?
                    }
                }
            }
        };

        let Some(paper_id) = found else {
            let properties = serde_json::json!({ "external": [ext.to_json()] });
            let StoredPaper { id, .. } = PaperRepository::get_or_create_declaring(
                &mut *conn,
                import.document_key,
                import.title,
                import.journal,
                import.decl,
                None,
                Some(&properties),
            )
            .await?;
            // A concurrent ingest of the document can have won the insert.
            let declares = paper_fields(&mut *conn, id, ext)
                .await?
                .is_some_and(|p| p.4);
            return Ok(if declares {
                ExternalPaperImport::Inserted { paper_id: id }
            } else {
                ExternalPaperImport::Undeclared { paper_id: id }
            });
        };

        let Some((_, doi, title, journal, declares)) =
            paper_fields(&mut *conn, paper_id, ext).await?
        else {
            return Err(DbError::NotFound {
                entity: "Paper".to_string(),
                id: paper_id,
            });
        };
        if !declares {
            return Ok(ExternalPaperImport::Undeclared { paper_id });
        }
        let differs = |stated: Option<&str>, stored: &Option<String>| matches!((stated, stored), (Some(a), Some(b)) if a != b);
        if !canonical_document_key(&doi)
            .eq_ignore_ascii_case(&canonical_document_key(import.document_key))
            || differs(import.title, &title)
            || differs(import.journal, &journal)
        {
            return Ok(ExternalPaperImport::Changed { paper_id });
        }
        if (import.title.is_none() || title.is_some())
            && (import.journal.is_none() || journal.is_some())
        {
            return Ok(ExternalPaperImport::Unchanged { paper_id });
        }
        let sql = viewer.splice_write(
            "SELECT EXISTS (SELECT 1 FROM papers p WHERE p.id = $1 /* {WRITABLE:p} */)",
            2,
        );
        let mut q = sqlx::query_scalar::<_, bool>(&sql).bind(paper_id);
        if let Some(w) = viewer.writable_bind() {
            q = q.bind(w);
        }
        if !q.fetch_one(&mut *conn).await? {
            return Ok(ExternalPaperImport::NotFilled { paper_id });
        }
        // The stored key, not the source's spelling of it: the lookup is
        // case-exact, and another spelling would insert a second paper.
        let filled = PaperRepository::get_or_create_stored(
            &mut *conn,
            &doi,
            import.title,
            import.journal,
            import.decl,
            None,
        )
        .await?;
        if filled.id != paper_id {
            return Err(DbError::InvalidData {
                reason: "this document has more than one paper in the declared scope; merge \
                         them, then import again"
                    .to_string(),
            });
        }
        Ok(ExternalPaperImport::Filled { paper_id })
    }
}

/// Serialize imports of one identity in one owner group until the caller's
/// transaction ends.
async fn lock_identity(
    conn: &mut sqlx::PgConnection,
    owner_group_id: Uuid,
    ext: &ExternalRef,
) -> Result<(), DbError> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended( \
             'epigraph.external_identity:' || $1::text || ':' || $2 || ':' || $3, 0))",
    )
    .bind(owner_group_id)
    .bind(&ext.scheme)
    .bind(&ext.id)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Lock the claim rows `ids` until the caller's transaction ends, in id order
/// so that two callers naming the same pair cannot deadlock on it. A row the
/// session may not update is not locked, and the writes that follow refuse it.
///
/// `NO KEY` is the lock the declaring `UPDATE` takes itself (it sets
/// `properties` and `updated_at`, no key column), so it is never raised
/// later. It conflicts with every other writer of the row and lets
/// foreign-key checks on the claim pass.
async fn lock_claims(conn: &mut sqlx::PgConnection, ids: [Uuid; 2]) -> Result<(), DbError> {
    sqlx::query(
        "-- VISIBILITY-EXEMPT: WRITE path. Locks the import's own claims on the caller's stamped transaction; returns no value of theirs.\n\
         SELECT 1 FROM claims WHERE id = ANY($1) ORDER BY id FOR NO KEY UPDATE",
    )
    .bind(ids.to_vec())
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Record that `agent`'s source states the public claim `claim` too, under
/// `ext`: the agent's `CORROBORATED` edge ([`crate::corroborated_act`]), once
/// per identity. It carries no belief and no authorship. Its identity is under
/// `source_identity`, not `external`, which would make the edge the identity's
/// record. The importer's transaction is stamped with `agent`, or migration
/// 438 refuses the edge.
async fn record_reassertion(
    conn: &mut sqlx::PgConnection,
    viewer: &crate::visibility::Viewer,
    key: Option<EdgeSigningKey<'_>>,
    agent: Uuid,
    claim: Uuid,
    ext: &ExternalRef,
) -> Result<(), DbError> {
    let sql = viewer.splice(
        &format!(
            "SELECT EXISTS (SELECT 1 FROM edges e \
              WHERE e.source_type = 'agent' AND e.source_id = $1 \
                AND e.target_type = 'claim' AND e.target_id = $2 \
                AND e.relationship = '{act}' AND {EDGE_IN_FORCE} \
                AND e.properties -> 'source_identity' ->> 'scheme' = $3 \
                AND e.properties -> 'source_identity' ->> 'id' = $4 \
                /* {{EDGE_VISIBILITY:e}} */)",
            act = crate::CORROBORATED_RELATIONSHIP
        ),
        5,
    );
    let mut q = sqlx::query_scalar::<_, bool>(&sql)
        .bind(agent)
        .bind(claim)
        .bind(&ext.scheme)
        .bind(&ext.id);
    if let Some(g) = viewer.group_bind() {
        q = q.bind(g);
    }
    if q.fetch_one(&mut *conn).await? {
        return Ok(());
    }
    EdgeRepository::create_signed_conn(
        &mut *conn,
        key,
        agent,
        "agent",
        claim,
        "claim",
        crate::CORROBORATED_RELATIONSHIP,
        Some(serde_json::json!({
            "tool": "external_import",
            "was_created": false,
            "source_identity": ext.to_json(),
        })),
        None,
        None,
    )
    .await?;
    Ok(())
}

/// The compared fields of paper `id`, and whether it declares `ext`.
async fn paper_fields(
    conn: &mut sqlx::PgConnection,
    id: Uuid,
    ext: &ExternalRef,
) -> Result<Option<StoredPaperFields>, DbError> {
    Ok(sqlx::query_as(
        r#"-- VISIBILITY-EXEMPT: WRITE path. The import's own paper, on the caller's stamped transaction.
         SELECT p.id, p.doi, p.title, p.journal,
                EXISTS (SELECT 1 FROM external_identifiers x
                         WHERE x.record_kind = 'paper' AND x.record_id = p.id
                           AND x.scheme = $2 AND x.external_id = $3)
           FROM papers p WHERE p.id = $1"#,
    )
    .bind(id)
    .bind(&ext.scheme)
    .bind(&ext.id)
    .fetch_optional(&mut *conn)
    .await?)
}

/// `stored` (a record's `properties.external`) with `ext` in place of its
/// entry for the same identity, or appended.
fn identities_with(stored: Option<&serde_json::Value>, ext: &ExternalRef) -> serde_json::Value {
    let field = |el: &serde_json::Value, k: &str| el[k].as_str().unwrap_or_default().to_string();
    let mut all: Vec<serde_json::Value> = stored
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter(|el| {
            ExternalRef::new(&field(el, "scheme"), &field(el, "id"), None)
                .is_none_or(|r| (&r.scheme, &r.id) != (&ext.scheme, &ext.id))
        })
        .cloned()
        .collect();
    all.push(ext.to_json());
    serde_json::Value::Array(all)
}

/// Why this edge is not one an import writes, or `None`. `relationship` is
/// the canonical spelling of `import.relationship`.
fn edge_import_refusal(
    import: &EdgeImport<'_>,
    relationship: &str,
    properties: &serde_json::Value,
) -> Option<String> {
    if !IMPORTABLE_EDGE_RELATIONSHIPS.contains(&relationship) {
        return Some(format!(
            "relationship '{relationship}' is not one an import writes; it takes one of {}",
            IMPORTABLE_EDGE_RELATIONSHIPS.join(", ")
        ));
    }
    if import.source_claim == import.target_claim {
        return Some("an edge links two different claims".to_string());
    }
    if !properties.is_object() {
        return Some("an edge's properties are a JSON object".to_string());
    }
    if properties.get("external").is_some() {
        return Some(
            "an imported edge's properties do not carry `external`; it is written from the \
             import's identity"
                .to_string(),
        );
    }
    crate::repos::claim::reserved_edge_property_refusal(properties).map(str::to_string)
}

fn undeclared_scope() -> DbError {
    DbError::InvalidData {
        reason: "an external import declares its owner group; it is never inherited".to_string(),
    }
}

fn held_by_another_kind(ext: &ExternalRef, held: &str, wanted: &str) -> DbError {
    DbError::InvalidData {
        reason: format!(
            "external identity {}:{} names a record of kind {held} in this owner group, not \
             {wanted}",
            ext.scheme, ext.id
        ),
    }
}

fn replaced_meanwhile(ext: &ExternalRef) -> DbError {
    DbError::Refused {
        kind: RefusalKind::State,
        message: format!(
            "the claim that held {}:{} was replaced or withdrawn by another write while this \
             import waited for it; nothing was written. Roll back and import it again: a repeat \
             starts from what that write left",
            ext.scheme, ext.id
        ),
    }
}

fn retired_content(ext: &ExternalRef, kind: &str) -> DbError {
    DbError::InvalidData {
        reason: format!(
            "the content stated for {}:{} is that of a retired {kind} of this identity, and an \
             import does not bring a retired record back; nothing was written",
            ext.scheme, ext.id
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_identity_is_normalised_as_the_trigger_stores_it() {
        let r = ExternalRef::new(" DOI ", " 10.1000/X1 ", Some(" ")).expect("valid");
        assert_eq!(r.scheme, "doi");
        assert_eq!(r.id, "10.1000/x1", "a DOI is case-insensitive");
        assert_eq!(r.version, None);
        assert_eq!(
            r.to_json(),
            serde_json::json!({"scheme": "doi", "id": "10.1000/x1"})
        );
        // ASCII letters only, as the trigger folds them; and only for DOIs.
        assert_eq!(
            ExternalRef::new("doi", "10.1/\u{c9}A", None)
                .expect("valid")
                .id,
            "10.1/\u{c9}a"
        );
        assert_eq!(
            ExternalRef::new("nanopub", "RAbC", None).expect("valid").id,
            "RAbC"
        );
        let v = ExternalRef::new("remote-epigraph", "abc", Some("2")).expect("valid");
        assert_eq!(v.to_json()["version"], "2");
    }

    #[test]
    fn a_malformed_identity_is_refused() {
        assert_eq!(ExternalRef::new("", "x", None), None);
        assert_eq!(ExternalRef::new("1doi", "x", None), None);
        assert_eq!(ExternalRef::new("do i", "x", None), None);
        assert_eq!(ExternalRef::new("doi", "  ", None), None);
        assert_eq!(ExternalRef::new(&"a".repeat(65), "x", None), None);
        assert!(ExternalRef::new(&"a".repeat(64), "x", None).is_some());
        assert_eq!(ExternalRef::new("doi", &"x".repeat(2049), None), None);
        assert_eq!(ExternalRef::new("doi", "x", Some(&"v".repeat(257))), None);
        assert!(ExternalRef::new("at+uri.v-2", "x", None).is_some());
    }

    #[test]
    fn a_successor_keeps_every_other_identity_and_one_entry_for_its_own() {
        let ext = ExternalRef::new("doi", "10.1/a", Some("2")).expect("valid");
        let stored = serde_json::json!([
            {"scheme": "DOI", "id": " 10.1/A ", "version": "1"},
            {"scheme": "nanopub", "id": "RA1"},
        ]);
        assert_eq!(
            identities_with(Some(&stored), &ext),
            serde_json::json!([
                {"scheme": "nanopub", "id": "RA1"},
                {"scheme": "doi", "id": "10.1/a", "version": "2"},
            ])
        );
        assert_eq!(
            identities_with(None, &ext),
            serde_json::json!([ext.to_json()])
        );
    }

    /// Every importable relationship is one the generic writers take between
    /// two claims, in its stored spelling.
    #[test]
    fn an_importable_relationship_is_no_acts_own_edge() {
        for rel in IMPORTABLE_EDGE_RELATIONSHIPS {
            assert_eq!(canonical_relationship(rel), *rel);
            assert!(!epigraph_core::edge::relationships::is_lineage_relationship(rel));
            assert!(!epigraph_core::edge::relationships::is_retired_equivalence_spelling(rel));
            assert_eq!(crate::authored_act_only_refusal(rel), None, "{rel}");
            assert_eq!(crate::corroborated_act_only_refusal(rel), None, "{rel}");
            assert_eq!(
                crate::ingest_only_edge_refusal("claim", "claim", rel),
                None,
                "{rel}"
            );
            assert_eq!(
                epigraph_core::relation_registry::write_refusal(rel, "claim", "claim"),
                None,
                "{rel}"
            );
        }
    }
}
