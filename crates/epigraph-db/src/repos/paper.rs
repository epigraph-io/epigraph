//! Paper entity repository.
//!
//! Papers are first-class graph nodes (entity_type = "paper") used by
//! hierarchical document ingestion. Since migration 246 a row carries the
//! tenancy of the ingest that wrote it and `papers` is unique on (document
//! key, scope): every public ingest of a DOI returns the one public row
//! (get-or-create semantics), and a group's private ingest returns its own. Re-ingestion is gated separately via the `processed_by`
//! edge with a `pipeline` property.

use sqlx::PgPool;
use tracing::instrument;
use uuid::Uuid;

use crate::errors::DbError;
use crate::repos::candidate_state::write_sees_sql;

#[derive(Debug, Clone)]
pub struct PaperRow {
    pub id: Uuid,
    pub doi: String,
    pub title: Option<String>,
    pub journal: Option<String>,
}

/// One readable `papers` row of a document with the scope it was written in:
/// [`PaperRepository::visible_copies_by_document_key`]. `visibility` is the
/// row's own (`public` or `group`); the owning group is deliberately not read,
/// so no caller can be shown another group's id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaperCopy {
    pub id: Uuid,
    pub doi: String,
    pub title: Option<String>,
    pub journal: Option<String>,
    pub visibility: String,
}

/// One claim a paper asserts, as [`PaperRepository::asserted_claims_conn`]
/// reads it: the claim id and, when the session reads the claim row, its
/// stored `content_hash`.
pub type AssertedClaim = (Uuid, Option<Vec<u8>>);

/// A `papers` row as `POST /api/v1/papers` answers it
/// ([`PaperRepository::registered_row`]) and `GET /api/v1/papers` lists it
/// ([`PaperRepository::list_visible`]).
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct RegisteredPaper {
    pub id: Uuid,
    pub doi: String,
    pub title: Option<String>,
    pub journal: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// `(visibility, owner_group_id)` of a declared paper write. A paper has no
/// parent to inherit from, so an `Inherited` declaration is refused here
/// rather than by the database's 23502.
fn declared(decl: epigraph_core::TenancyDecl) -> Result<(&'static str, Uuid), DbError> {
    match (decl.visibility_bind(), decl.owner_group_bind()) {
        (Some(v), Some(g)) => Ok((v, g)),
        _ => Err(DbError::InvalidData {
            reason: "a papers row must be written with a declared tenancy (visibility and \
                     owner group); a paper has no parent to inherit one from"
                .to_string(),
        }),
    }
}

/// A `papers` row as [`PaperRepository::get_or_create_stored`] left it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPaper {
    pub id: Uuid,
    /// The title the row holds AFTER the call. A hit fills only a NULL title,
    /// and only for a writer of the row's owner group, so this can differ from
    /// the title the caller passed, or be absent (backlog 288801f8), and it is
    /// the one a response should report.
    pub title: Option<String>,
}

/// [`PaperRepository::planned`]: what a get-or-create in one scope would
/// return, read without writing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedPaper {
    /// The existing row's id, else the id a new row of that scope is to be
    /// inserted with: [`public_paper_id`] for a public row, a fresh RANDOM id
    /// for a group's row. Pass it to [`PaperRepository::get_or_create_stored`]
    /// so the walk inserts the row under the id its caller was told.
    pub id: Uuid,
    /// The stored title, else (no row, or a NULL title the caller may fill)
    /// the caller's, which is what the fill-only upsert leaves. `None` for a
    /// NULL title on a row of a group the caller does not write.
    pub title: Option<String>,
    /// Whether that scope already has a row under some spelling of the key.
    pub exists: bool,
}

/// What [`PaperRepository::set_source_digest_if_null`] left on the row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceDigestSet {
    /// The row had no digest; it now holds the one given.
    Set,
    /// The row already held the one given.
    Unchanged,
    /// The row has none and keeps none: it belongs to a group the session does
    /// not write (migration 543).
    NotWritable,
    /// The row already held another digest, which it keeps (set once).
    Mismatch {
        /// The digest the row holds.
        stored: String,
    },
}

/// Whether `s` has the shape `papers.source_digest`'s CHECK admits: 64
/// lowercase hex characters, as `blake3::Hash::to_hex` writes a digest.
#[must_use]
pub fn is_source_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// UUIDv5 namespace for [`public_paper_id`].
pub const PAPER_NAMESPACE: Uuid = Uuid::from_bytes([
    0x5a, 0x9e, 0x7d, 0x10, 0x3c, 0x2b, 0x4f, 0x61, 0x8e, 0x0d, 0x6a, 0x47, 0xb3, 0x19, 0xc2, 0xf8,
]);

/// The id a NEW PUBLIC `papers` row of `doi` is inserted with: a UUIDv5 of
/// its [`canonical_document_key`], so every spelling of the key gives the same
/// id, a re-ingest after a failed walk gets the id the first attempt
/// announced, and two concurrent public ingests of a new document agree on it.
///
/// Public rows only. Since migration 246 a document has one row per SCOPE, and
/// a group's private copy gets a random id instead
/// ([`PaperRepository::planned`]): a private copy cannot share the public
/// row's id (one primary key), and an id computable from the document key
/// would let anyone name a group's private copy and probe whether it exists.
/// A public row written before this keeps its random id; an existing row's id
/// always wins over this one.
#[must_use]
pub fn public_paper_id(doi: &str) -> Uuid {
    Uuid::new_v5(&PAPER_NAMESPACE, canonical_document_key(doi).as_bytes())
}

/// Every spelling a DOI key `raw` can be stored under, ASCII-lower-cased:
/// [`document_key_spellings`], and the bare DOI behind each resolver prefix.
/// Empty when `raw` names no DOI. The registrant is any run of digits and dots
/// (`10.6/x`, `10.1000.10/x`), wider than [`is_bare_doi`]: this decides only
/// whether letter case matters, not what a key is stored as.
#[must_use]
pub fn folded_doi_spellings(raw: &str) -> Vec<String> {
    let t = canonical_document_key(raw);
    let bare = strip_document_key_prefix(&t).map_or(t.as_str(), str::trim_start);
    let is_doi = bare
        .strip_prefix("10.")
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(registrant, suffix)| {
            registrant.bytes().any(|b| b.is_ascii_digit())
                && registrant.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                && !suffix.trim().is_empty()
        });
    if !is_doi {
        return Vec::new();
    }
    let mut out: Vec<String> = document_key_spellings(raw)
        .into_iter()
        .chain(std::iter::once(bare.to_string()))
        .chain(DOI_KEY_PREFIXES.iter().map(|p| format!("{p}{bare}")))
        .map(|s| s.to_ascii_lowercase())
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// The lookup of [`PaperRepository::find_in_scope_ignoring_case`]: the
/// [`folded_doi_spellings`] are bound at `$bind`, and `scope` is a trusted
/// literal as in [`document_key_rows_in_sql`]. The first comparison is the
/// index condition; its fold follows the database's locale, so the second
/// narrows it to ASCII. Public so a plan test can EXPLAIN it.
#[must_use]
pub fn doi_ignoring_case_sql(bind: usize, scope: &str) -> String {
    format!(
        "SELECT id FROM papers \
          WHERE {DOCUMENT_KEY_FOLD}(doi) = ANY(SELECT {DOCUMENT_KEY_FOLD}(s) \
                                                FROM unnest(${bind}::text[]) AS s) \
            AND lower(doi COLLATE \"C\") = ANY(${bind}::text[]) AND ({scope}) \
          ORDER BY doi COLLATE \"C\" LIMIT 1"
    )
}

/// The scope predicate every in-scope `papers` lookup splices into
/// [`document_key_first_in_sql`]: the declared scope's row, never another's.
/// `vis` and `owner` are the bind numbers of the declaration's visibility and
/// owner group (trusted literals, never caller input). Public so a plan test
/// can EXPLAIN the lookup with the very predicate the repository splices.
#[must_use]
pub fn in_scope_predicate(vis: usize, owner: usize) -> String {
    format!("visibility = ${vis}::text AND (${vis}::text = 'public' OR owner_group_id = ${owner}::uuid)")
}

/// Whether the session may change the `papers` row `alias`: `papers_update`'s
/// `WITH CHECK` (migration 543) without its definer arm, which no statement of
/// this repository runs under. Keep the two in step: a row this admits and the
/// policy does not would refuse the whole statement (42501), where a reader of
/// a shared public paper is to get the row as it is.
fn session_may_change_sql(alias: &str) -> String {
    format!(
        "((SELECT public.epigraph_bypass()) \
          OR {alias}.owner_group_id = ANY ((SELECT public.epigraph_writable_groups())::uuid[]))"
    )
}

pub struct PaperRepository;

impl PaperRepository {
    /// [`Self::get_or_create_stored`] without the stored title, inserting a
    /// new group row under a random id.
    ///
    /// # Errors
    /// Every error of [`Self::get_or_create_stored`].
    pub async fn get_or_create(
        conn: &mut sqlx::PgConnection,
        doi: &str,
        title: Option<&str>,
        journal: Option<&str>,
        decl: epigraph_core::TenancyDecl,
    ) -> Result<Uuid, DbError> {
        Ok(
            Self::get_or_create_stored(conn, doi, title, journal, decl, None)
                .await?
                .id,
        )
    }

    /// Insert a paper in the scope `decl` names, or return the existing row of
    /// that scope if the document key already exists there under any of its
    /// spellings, with the title the row holds after the call.
    ///
    /// # One row per document per scope (migration 246)
    ///
    /// `papers` carries the tenancy of the ingest that wrote it. A PUBLIC row
    /// is shared: every public writer of a document converges on its one public
    /// row, whoever owns it (that is how two sources corroborate, and why a
    /// public ingest behaves as it did before 246). A GROUP row belongs to its
    /// owner group: a team's private ingest of a document another team holds
    /// privately creates its own row and learns nothing about the other's.
    /// The lookup therefore matches the declared SCOPE, not merely what the
    /// session can see: a member sees both its group's row and the public one,
    /// and must reuse the one its declaration names.
    ///
    /// Run it on the writer's STAMPED connection (`decl` is the ingest's
    /// resolved declaration). Row security admits the INSERT only for an owner
    /// group the session writes; the conflicting row of a scope is always one
    /// the writer can read (public, or its own group's), so the upsert never
    /// lands on a hidden row.
    ///
    /// # The id of a new row
    ///
    /// A new PUBLIC row takes [`public_paper_id`], derived from the document
    /// key, whatever `group_copy_id` says, unless that id is already held by
    /// a row this scope's lookup cannot find (another document's row, or a
    /// row moved out of the public scope): the insert then falls back to a
    /// random id rather than failing for good, and a detached ingest's
    /// announced id differs from the stored one. A new GROUP row takes
    /// `group_copy_id` when given (the random id [`Self::planned`] chose and a
    /// detached ingest already announced), else a fresh random one: never an
    /// id derivable from the key (see [`public_paper_id`]), so a
    /// `group_copy_id` equal to it is ignored.
    ///
    /// The key is matched through [`document_key_spellings`] and
    /// [`document_key_first_in_sql`] within the declared scope, canonical
    /// first, so a row an older writer stored under a resolver URL
    /// (`https://doi.org/10.x/y`, or a case variant of its prefix such as
    /// `HTTPS://DOI.ORG/10.x/y`) is reused rather than twinned (backlogs
    /// 90756d26, f3a3ca54). A new row is stored under the
    /// [`canonical_document_key`].
    ///
    /// **A hit fills only NULL fields** (backlog 62ce37ca): the row found keeps
    /// its `title` and `journal`; a provided value is written only where the
    /// stored one is NULL.
    ///
    /// **And only for a writer of the row's owner group** (migration 543). A
    /// public row is shared by every public writer of the document, but its
    /// fields are its owner's: any other writer gets the row as it stands. That
    /// arm locks the row as the UPDATE would, because an ingest reads the
    /// document's authors under this lock and a merge or a correction of the
    /// paper waits for it.
    ///
    /// # A concurrent creator
    ///
    /// The insert is `ON CONFLICT DO NOTHING` with no conflict target, so a
    /// concurrent writer of the same new row in the same scope makes this
    /// statement wait for it and then insert nothing, whichever unique index
    /// the two collide on first: the document-key-per-scope index, or the
    /// primary key (two public creators insert the same derived id, and an
    /// `ON CONFLICT` naming only the key index would raise 23505 on the
    /// primary key in that race). The statement then runs once more, on a
    /// fresh snapshot that sees the winner's row, and takes the hit arm
    /// (fill-only), so the loser returns the winner's row. That second run is
    /// why this takes one connection rather than any executor: a pool caller
    /// passes `&mut *pool.acquire().await?`.
    ///
    /// # Errors
    /// `DbError::InvalidData` for an undeclared (`Inherited`) `decl`: a paper
    /// has no parent to inherit from. [`crate::errors::lock_conflict_refusal`]
    /// if another transaction kept the row for the session's whole
    /// `statement_timeout`. `DbError::QueryFailed` if the statement fails,
    /// including a row-security refusal (42501) for an owner group the
    /// session does not write. `DbError::InvalidData` if the insert collided
    /// on every id it tried with a row its re-runs still cannot find.
    // The document's own text stays out of the span: the row may be private.
    #[instrument(skip(conn, doi, title, journal))]
    pub async fn get_or_create_stored(
        conn: &mut sqlx::PgConnection,
        doi: &str,
        title: Option<&str>,
        journal: Option<&str>,
        decl: epigraph_core::TenancyDecl,
        group_copy_id: Option<Uuid>,
    ) -> Result<StoredPaper, DbError> {
        Self::get_or_create_declaring(conn, doi, title, journal, decl, group_copy_id, None).await
    }

    /// [`Self::get_or_create_stored`], a NEW row carrying `properties` (an
    /// external import's `{external: [...]}`; none is `{}`). A hit never
    /// touches the stored properties: the application role may set them only
    /// at INSERT.
    ///
    /// # Errors
    /// As [`Self::get_or_create_stored`].
    pub(crate) async fn get_or_create_declaring(
        conn: &mut sqlx::PgConnection,
        doi: &str,
        title: Option<&str>,
        journal: Option<&str>,
        decl: epigraph_core::TenancyDecl,
        group_copy_id: Option<Uuid>,
        properties: Option<&serde_json::Value>,
    ) -> Result<StoredPaper, DbError> {
        let (visibility, owner) = declared(decl)?;
        let canonical = canonical_document_key(doi);
        let spellings = document_key_spellings(doi);
        let derived = public_paper_id(doi);
        let new_id = if visibility == "public" {
            derived
        } else {
            // Never the derived id, even if a caller passes it: a group copy
            // under an id computable from the key is the shape the id policy
            // forbids, and it would squat the public row's id as well.
            group_copy_id
                .filter(|id| *id != derived)
                .unwrap_or_else(Uuid::new_v4)
        };
        // Runtime-checked, not `query!`: CI's migration runner is built
        // `SQLX_OFFLINE`, so a new compile-time query cannot be cached
        // before the schema it is checked against exists.
        let sql = format!(
            r#"
            WITH found AS (
                {first}
            ),
            updated AS (
                UPDATE papers p SET
                    title = COALESCE(p.title, $3::text),
                    journal = COALESCE(p.journal, $4::text)
                FROM found
                WHERE p.id = found.id AND {may_change}
                RETURNING p.id, p.title
            ),
            kept AS (
                SELECT p.id, p.title FROM papers p, found
                WHERE p.id = found.id AND NOT {may_change}
                FOR NO KEY UPDATE OF p
            ),
            inserted AS (
                INSERT INTO papers (id, doi, title, journal, visibility, owner_group_id, properties)
                SELECT $7::uuid, $2::text, $3::text, $4::text, $5::text, $6::uuid,
                       COALESCE($8::jsonb, '{{}}'::jsonb)
                WHERE NOT EXISTS (SELECT 1 FROM found)
                ON CONFLICT DO NOTHING
                RETURNING id, title
            )
            SELECT id, title FROM updated
            UNION ALL
            SELECT id, title FROM kept
            UNION ALL
            SELECT id, title FROM inserted
            "#,
            first = document_key_first_in_sql("id", 1, &in_scope_predicate(5, 6)),
            may_change = session_may_change_sql("p"),
        );
        // Each id is tried twice: the second run is the race loser's (see
        // above). A public insert whose derived id is held by a row its scope
        // lookup cannot see (another document's row, or a row moved out of
        // the public scope) falls back to a random id, so that row cannot
        // block the document's public row for good; that is the one case in
        // which a new public row does not take the derived id.
        let fallback = (visibility == "public").then(Uuid::new_v4);
        for id in [Some(new_id), fallback].into_iter().flatten() {
            for _ in 0..2 {
                let row: Option<(Uuid, Option<String>)> = sqlx::query_as(&sql)
                    .bind(&spellings)
                    .bind(&canonical)
                    .bind(title)
                    .bind(journal)
                    .bind(visibility)
                    .bind(owner)
                    .bind(id)
                    .bind(properties)
                    .fetch_optional(&mut *conn)
                    .await
                    // One row by its key: the statement takes long only when it
                    // waits for another writer of that row.
                    .map_err(crate::errors::lock_wait_error)?;
                if let Some((id, title)) = row {
                    return Ok(StoredPaper { id, title });
                }
            }
            if fallback.is_some_and(|f| f != id) {
                tracing::warn!(
                    "papers: a new public row's derived id is held by a row outside its \
                     scope lookup; inserting it under a random id"
                );
            }
        }
        // Generic on purpose: which row holds the id is not the caller's to learn.
        Err(DbError::InvalidData {
            reason: "papers: could not insert or find the row of this document key in the \
                     declared scope"
                .to_string(),
        })
    }

    /// `e` is the database refusing a NEW `papers` row that has no title.
    ///
    /// Migration 001 lets `title` be NULL (the title is not known yet, and a
    /// later registration fills it), but a `papers` table older than 001 can
    /// require one. An existing row is found and returned with or without a
    /// title, so only a first registration meets this. The caller's fix is to
    /// give the title; storing a stand-in for it would keep the real one out,
    /// since a stored title is never overwritten.
    #[must_use]
    pub fn is_missing_title(e: &DbError) -> bool {
        let DbError::QueryFailed { source } = e else {
            return false;
        };
        source
            .as_database_error()
            .and_then(|d| d.try_downcast_ref::<sqlx::postgres::PgDatabaseError>())
            .is_some_and(|d| {
                d.code() == "23502" && d.table() == Some("papers") && d.column() == Some("title")
            })
    }

    /// This database's `papers` requires a title, so that registering a new
    /// paper without one meets [`Self::is_missing_title`].
    ///
    /// # Errors
    /// The query failing.
    pub async fn requires_title(conn: &mut sqlx::PgConnection) -> Result<bool, DbError> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute \
                             WHERE attrelid = 'public.papers'::regclass \
                               AND attname = 'title' AND attnotnull AND NOT attisdropped)",
        )
        .fetch_one(conn)
        .await?)
    }

    /// What [`Self::get_or_create_stored`] in the scope `decl` names WOULD
    /// return, read without writing: the existing row's id and its title
    /// filled the way the upsert fills it; or, when that scope has no row of
    /// the key, the id a new row is to take ([`public_paper_id`] for a public
    /// row, a fresh random id for a group's) and the caller's title.
    ///
    /// For the detached ingest handlers, which answer the caller before the
    /// walk that writes the row has run (backlog b995f117): they pass
    /// [`PlannedPaper::id`] to the walk's [`Self::get_or_create_stored`], so a
    /// new group copy is inserted under the random id announced. Read on the
    /// writer's stamped connection, with the same in-scope lookup as the
    /// upsert's. The prediction holds unless another writer creates the row
    /// of that scope in between (a concurrent ingest of the same document in
    /// the same scope; for a group copy, its random id then differs, and the
    /// walk converges on the other writer's row).
    ///
    /// # Errors
    /// `DbError::InvalidData` for an undeclared `decl`; `DbError::QueryFailed`
    /// if the query fails.
    pub async fn planned<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        doi: &str,
        title: Option<&str>,
        decl: epigraph_core::TenancyDecl,
    ) -> Result<PlannedPaper, DbError> {
        let (visibility, owner) = declared(decl)?;
        // `m` is the alias `document_key_first_in_sql` gives the row.
        let found: Option<(Uuid, Option<String>, bool)> =
            sqlx::query_as(&document_key_first_in_sql(
                &format!("id, title, {}", session_may_change_sql("m")),
                1,
                &in_scope_predicate(2, 3),
            ))
            .bind(document_key_spellings(doi))
            .bind(visibility)
            .bind(owner)
            .fetch_optional(executor)
            .await?;
        Ok(match found {
            Some((id, stored, may_fill)) => PlannedPaper {
                id,
                title: stored.or_else(|| title.filter(|_| may_fill).map(str::to_string)),
                exists: true,
            },
            None => PlannedPaper {
                id: if visibility == "public" {
                    public_paper_id(doi)
                } else {
                    Uuid::new_v4()
                },
                title: title.map(str::to_string),
                exists: false,
            },
        })
    }

    /// The id of the row of `doi` in the scope `decl` names (see
    /// [`Self::get_or_create`]), under any spelling, canonical first, else a
    /// legacy row of that scope keyed on a case variant of a resolver prefix
    /// (backlog f3a3ca54); `None` when that scope has none. The row a write declared with `decl` would
    /// reuse, read on the writer's stamped connection.
    ///
    /// # Errors
    /// `DbError::InvalidData` for an undeclared `decl`; `DbError::QueryFailed`
    /// if the query fails.
    pub async fn find_in_scope<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        doi: &str,
        decl: epigraph_core::TenancyDecl,
    ) -> Result<Option<Uuid>, DbError> {
        let (visibility, owner) = declared(decl)?;
        Ok(sqlx::query_scalar(&document_key_first_in_sql(
            "id",
            1,
            &in_scope_predicate(2, 3),
        ))
        .bind(document_key_spellings(doi))
        .bind(visibility)
        .bind(owner)
        .fetch_optional(executor)
        .await?)
    }

    /// [`Self::find_in_scope`] for a DOI with the whole key compared without
    /// regard to letter case (ASCII, as DOI names are): the row a source's
    /// other spelling of the DOI names. `None` for a key that is no DOI.
    ///
    /// For a caller that would otherwise insert a second row. The ingest's own
    /// lookup keeps the suffix case-exact ([`canonical_document_key`]). Run it
    /// after a miss of [`Self::find_in_scope`], which ranks exact spellings
    /// first; of several rows that differ only in case this returns the first
    /// by key. An index probe of `papers_doi_fold_idx` (migration 351), under
    /// row security too.
    ///
    /// # Errors
    /// `DbError::InvalidData` for an undeclared `decl`; `DbError::QueryFailed`
    /// if the query fails.
    pub async fn find_in_scope_ignoring_case<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        doi: &str,
        decl: epigraph_core::TenancyDecl,
    ) -> Result<Option<Uuid>, DbError> {
        let (visibility, owner) = declared(decl)?;
        let keys = folded_doi_spellings(doi);
        if keys.is_empty() {
            return Ok(None);
        }
        Ok(
            sqlx::query_scalar(&doi_ignoring_case_sql(1, &in_scope_predicate(2, 3)))
                .bind(keys)
                .bind(visibility)
                .bind(owner)
                .fetch_optional(executor)
                .await?,
        )
    }

    /// Every `papers` row of the document `raw` names that `viewer` may read,
    /// under any of its [`document_key_spellings`] ([`document_key_rows_sql`]:
    /// a legacy row keyed on a case variant of a resolver prefix only when no
    /// readable row has an exact spelling, backlog f3a3ca54): spelling order
    /// first (canonical, then as given, then legacy resolver spellings, then a
    /// case-variant row), then the
    /// viewer's own GROUP rows before the public one (the copy a team's ingest
    /// wrote is the one its member asked about), then oldest first.
    ///
    /// Migration 246 gives `papers` row security, so on `viewer`'s stamped
    /// connection a row of another group's private ingest is simply absent: no
    /// existence oracle. Run it on that connection so the predicate spliced
    /// here and the row security agree: the exact-spelling gate of the
    /// case-variant fallback is filtered by that row security alone, so a
    /// hidden row never suppresses the fallback for a readable one.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the query fails.
    pub async fn visible_by_document_key(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        raw: &str,
    ) -> Result<Vec<PaperRow>, DbError> {
        Ok(Self::visible_copies_by_document_key(conn, viewer, raw)
            .await?
            .into_iter()
            .map(|c| PaperRow {
                id: c.id,
                doi: c.doi,
                title: c.title,
                journal: c.journal,
            })
            .collect())
    }

    /// One page of the registered papers `viewer` may read, newest first
    /// (`created_at DESC, id DESC`, so `offset` paging is stable across papers
    /// registered in the same instant), and how many there are in all.
    ///
    /// Run it on the viewer's stamped connection: the predicate here and the
    /// row security of migration 246 admit the same rows.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if a query fails.
    pub async fn list_visible(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        limit: i64,
        offset: i64,
    ) -> Result<(Vec<RegisteredPaper>, i64), DbError> {
        let rows: Vec<RegisteredPaper> = sqlx::query_as(
            "SELECT id, doi, title, journal, created_at FROM papers \
             WHERE ($3::bool OR visibility = 'public' OR owner_group_id = ANY($4::uuid[])) \
             ORDER BY created_at DESC, id DESC LIMIT $1 OFFSET $2",
        )
        .bind(limit)
        .bind(offset)
        .bind(viewer.bypass_bind())
        .bind(viewer.group_bind().unwrap_or(&[]))
        .fetch_all(&mut *conn)
        .await?;
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM papers \
             WHERE ($1::bool OR visibility = 'public' OR owner_group_id = ANY($2::uuid[]))",
        )
        .bind(viewer.bypass_bind())
        .bind(viewer.group_bind().unwrap_or(&[]))
        .fetch_one(&mut *conn)
        .await?;
        Ok((rows, total))
    }

    /// The registered paper `id` as `viewer` reads it, by the predicate of
    /// [`Self::list_visible`]; `None` when no paper has this id and when the
    /// viewer cannot read the one that does. A row merged into another copy of
    /// its document is still returned ([`Self::resolve_merged_conn`] names the
    /// survivor).
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the query fails.
    pub async fn get_visible(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        id: Uuid,
    ) -> Result<Option<RegisteredPaper>, DbError> {
        Ok(sqlx::query_as(
            "SELECT id, doi, title, journal, created_at FROM papers \
             WHERE id = $1 \
               AND ($2::bool OR visibility = 'public' OR owner_group_id = ANY($3::uuid[]))",
        )
        .bind(id)
        .bind(viewer.bypass_bind())
        .bind(viewer.group_bind().unwrap_or(&[]))
        .fetch_optional(conn)
        .await?)
    }

    /// [`Self::list_visible`], only the rows of the document `raw` names under
    /// any spelling of its key ([`document_key_spellings`]): the canonical
    /// spelling first, and a case-variant legacy key only when no exact
    /// spelling is stored (backlog f3a3ca54). The viewer's predicate is in
    /// both arms and in the exact-spelling gate of the shared lookup
    /// ([`document_key_rows_in_sql`]).
    ///
    /// # Errors
    /// `DbError::QueryFailed` if a query fails.
    pub async fn list_visible_by_document_key(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        raw: &str,
        limit: i64,
        offset: i64,
    ) -> Result<(Vec<RegisteredPaper>, i64), DbError> {
        let spellings = document_key_spellings(raw);
        let rows: Vec<RegisteredPaper> = sqlx::query_as(&format!(
            "SELECT id, doi, title, journal, created_at FROM ({matched}) AS m \
             ORDER BY array_position($1::text[], m.doi), m.doi \
             LIMIT $2 OFFSET $3",
            matched = document_key_rows_in_sql(
                "id, doi, title, journal, created_at",
                1,
                "$4::bool OR visibility = 'public' OR owner_group_id = ANY($5::uuid[])",
            ),
        ))
        .bind(&spellings)
        .bind(limit)
        .bind(offset)
        .bind(viewer.bypass_bind())
        .bind(viewer.group_bind().unwrap_or(&[]))
        .fetch_all(&mut *conn)
        .await?;
        let total: i64 = sqlx::query_scalar(&format!(
            "SELECT COUNT(*) FROM ({counted}) AS m",
            counted = document_key_rows_in_sql(
                "id",
                1,
                "$2::bool OR visibility = 'public' OR owner_group_id = ANY($3::uuid[])",
            ),
        ))
        .bind(&spellings)
        .bind(viewer.bypass_bind())
        .bind(viewer.group_bind().unwrap_or(&[]))
        .fetch_one(&mut *conn)
        .await?;
        Ok((rows, total))
    }

    /// [`Self::visible_by_document_key`], each row with its `visibility`
    /// (backlog 1b1e16a5): the same rows in the same order, so a caller can
    /// tell a document's copies in different scopes apart.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the query fails.
    pub async fn visible_copies_by_document_key(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        raw: &str,
    ) -> Result<Vec<PaperCopy>, DbError> {
        let sql = viewer.splice(
            &format!(
                "SELECT p.id, p.doi, p.title, p.journal, p.visibility FROM ({rows}) AS p \
                  WHERE TRUE /* {{VISIBILITY:p}} */ \
                  ORDER BY array_position($1::text[], p.doi), (p.visibility = 'group') DESC, \
                           p.created_at, p.id",
                rows = document_key_rows_sql("*", 1),
            ),
            2,
        );
        let mut q =
            sqlx::query_as::<_, (Uuid, String, Option<String>, Option<String>, String)>(&sql)
                .bind(document_key_spellings(raw));
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(&mut *conn)
            .await?
            .into_iter()
            .map(|(id, doi, title, journal, visibility)| PaperCopy {
                id,
                doi,
                title,
                journal,
                visibility,
            })
            .collect())
    }

    /// The row [`Self::get_or_create`] just returned, read back on the SAME
    /// connection (the writer's stamped transaction) for a response:
    /// `POST /api/v1/papers`. The id came from that write, so row security on
    /// that connection already admits it; there is no viewer to spend.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the query fails or no row has this id.
    pub async fn registered_row<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        id: Uuid,
    ) -> Result<RegisteredPaper, DbError> {
        let (id, doi, title, journal, created_at) = sqlx::query_as::<
            _,
            (
                Uuid,
                String,
                Option<String>,
                Option<String>,
                chrono::DateTime<chrono::Utc>,
            ),
        >(
            "SELECT id, doi, title, journal, COALESCE(created_at, now()) FROM papers WHERE id = $1",
        )
        .bind(id)
        .fetch_one(executor)
        .await?;
        Ok(RegisteredPaper {
            id,
            doi,
            title,
            journal,
            created_at,
        })
    }

    /// Find the paper a caller-supplied document key names, under any stored
    /// spelling of it ([`document_key_spellings`] through
    /// [`document_key_first_sql`]): the canonical key first, then the key as
    /// given, then each legacy resolver-prefix spelling, and only when none of
    /// those is stored, a legacy row whose prefix differs from them only in
    /// letter case. `None` if no row matches.
    ///
    /// Runtime-checked, not `query!`, for the reason given in
    /// [`Self::get_or_create`].
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn find_by_document_key(
        pool: &PgPool,
        raw: &str,
    ) -> Result<Option<PaperRow>, DbError> {
        use sqlx::Row;
        let row = sqlx::query(&document_key_first_sql("id, doi, title, journal", 1))
            .bind(document_key_spellings(raw))
            .fetch_optional(pool)
            .await?;
        Ok(row.map(|r| PaperRow {
            id: r.get("id"),
            doi: r.get("doi"),
            title: r.get("title"),
            journal: r.get("journal"),
        }))
    }

    /// Find a paper by DOI, matching the stored key EXACTLY (no spelling
    /// expansion; see [`Self::find_by_document_key`]). Returns `None` if no
    /// paper has this DOI.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn find_by_doi(pool: &PgPool, doi: &str) -> Result<Option<PaperRow>, DbError> {
        // Use `as "title?"` to override sqlx introspection: the migration
        // declares `title` nullable; the dev DB has historical NOT NULL drift.
        let row = sqlx::query!(
            r#"
            SELECT id, doi, title as "title?", journal
            FROM papers
            WHERE doi = $1
            "#,
            doi
        )
        .fetch_optional(pool)
        .await?;
        Ok(row.map(|r| PaperRow {
            id: r.id,
            doi: r.doi,
            title: r.title,
            journal: r.journal,
        }))
    }

    /// The paper `id` names today: the surviving row when `id` was merged into
    /// another copy of its document (migration 406) and that merge still
    /// stands, else `id` itself.
    ///
    /// `epigraph_paper_merged_into` decides who learns of a merge: only a
    /// session that may read both the merged row and the survivor. For every
    /// other session `id` comes back unchanged, exactly as for a paper never
    /// merged or an unknown id, so a caller treats the two alike. Run it on the
    /// caller's stamped connection: the stamp is what that check reads.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    pub async fn resolve_merged_conn(
        conn: &mut sqlx::PgConnection,
        id: Uuid,
    ) -> Result<Uuid, DbError> {
        // Runtime-checked, not `query!`: see `get_or_create`.
        let survivor: Option<Uuid> =
            sqlx::query_scalar("SELECT public.epigraph_paper_merged_into($1)")
                .bind(id)
                .fetch_one(conn)
                .await?;
        Ok(survivor.unwrap_or(id))
    }

    /// The source licence recorded for a paper (migration 226), or `None`
    /// when none is recorded or no paper has this id. `None` means "unknown",
    /// which every caller must treat as all rights reserved. Ingest only READS
    /// this; it is set by an operator, never from an extraction, so a caller
    /// cannot declare its own source open-licensed (backlog 8709d128). The
    /// database enforces that since migration 255 (backlog 9ee6799d): the
    /// application role holds no INSERT or UPDATE on `licence`, and no UPDATE
    /// on `doi` or `id`, so it can neither write a licence nor move a licensed
    /// row onto another DOI (this is read by id after a lookup by DOI). The
    /// operator writes it through the audited `epigraph_set_paper_licence`.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor))]
    pub async fn licence<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        paper_id: Uuid,
    ) -> Result<Option<String>, DbError> {
        // Runtime-checked, not `query!`: see `get_or_create`.
        let licence: Option<Option<String>> =
            sqlx::query_scalar("SELECT licence FROM papers WHERE id = $1")
                .bind(paper_id)
                .fetch_optional(executor)
                .await?;
        Ok(licence.flatten())
    }

    /// The paper's recorded source digest (migration 377): the BLAKE3 hex of
    /// the exact UTF-8 `source_text` of the first Tier-1 ingest that set it,
    /// `None` when none has, or when the caller's connection reads no row of
    /// `paper_id`.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor))]
    pub async fn source_digest<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        paper_id: Uuid,
    ) -> Result<Option<String>, DbError> {
        // Runtime-checked, not `query!`: see `get_or_create`.
        let digest: Option<Option<String>> =
            sqlx::query_scalar("SELECT source_digest FROM papers WHERE id = $1")
                .bind(paper_id)
                .fetch_optional(executor)
                .await?;
        Ok(digest.flatten())
    }

    /// Record `digest` as the paper's source digest when it has none
    /// (migration 377), and say what the row holds after the call.
    ///
    /// The UPDATE is guarded on `source_digest IS NULL`, so it never moves a
    /// stored digest: a row that already holds one answers
    /// [`SourceDigestSet::Unchanged`] (the same value) or
    /// [`SourceDigestSet::Mismatch`] (another value, which is kept). It is
    /// guarded on write authority too: a row without a digest that belongs to a
    /// group the session does not write answers
    /// [`SourceDigestSet::NotWritable`], so a second team's ingest of a shared
    /// public paper goes on. The
    /// database's own set-once trigger (`PSD01`) is the backstop for every
    /// other writer; should this statement meet it, it is answered as the
    /// state refusal it is.
    ///
    /// Two statements on one connection: under READ COMMITTED the read after
    /// a guarded UPDATE that matched nothing takes a fresh snapshot, so it
    /// sees a concurrent writer's committed digest rather than the NULL the
    /// UPDATE's snapshot held.
    ///
    /// # Errors
    /// `DbError::InvalidData` if `digest` is not 64 lowercase hex characters
    /// (the column's CHECK), or if the connection reads no row of
    /// `paper_id`; `DbError::Refused` (state) for `PSD01`;
    /// `DbError::QueryFailed` for any other failure, including a row-security
    /// or column-privilege refusal (42501).
    #[instrument(skip(conn))]
    pub async fn set_source_digest_if_null(
        conn: &mut sqlx::PgConnection,
        paper_id: Uuid,
        digest: &str,
    ) -> Result<SourceDigestSet, DbError> {
        if !is_source_digest(digest) {
            return Err(DbError::InvalidData {
                reason: "papers.source_digest must be 64 lowercase hex characters (a BLAKE3 \
                         digest)"
                    .to_string(),
            });
        }
        let written: Option<Uuid> = sqlx::query_scalar(&format!(
            "UPDATE papers p SET source_digest = $2 \
              WHERE p.id = $1 AND p.source_digest IS NULL AND {} \
             RETURNING p.id",
            session_may_change_sql("p"),
        ))
        .bind(paper_id)
        .bind(digest)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| DbError::from_definer(e, crate::refusal_codes::Family::Psd))?;
        if written.is_some() {
            return Ok(SourceDigestSet::Set);
        }
        // Not `source_digest`: a row without a digest is not an absent row.
        let row: Option<Option<String>> =
            sqlx::query_scalar("SELECT source_digest FROM papers WHERE id = $1")
                .bind(paper_id)
                .fetch_optional(&mut *conn)
                .await?;
        match row {
            Some(Some(stored)) if stored == digest => Ok(SourceDigestSet::Unchanged),
            Some(Some(stored)) => Ok(SourceDigestSet::Mismatch { stored }),
            Some(None) => Ok(SourceDigestSet::NotWritable),
            None => Err(DbError::InvalidData {
                reason: format!("papers: no row {paper_id} to record a source digest on"),
            }),
        }
    }

    /// Every claim the paper `paper_id` asserts through an in-force,
    /// ingest-written `paper -asserts-> claim` edge, with the claim's stored
    /// `content_hash` when the caller's connection can read the claim row
    /// (`None` otherwise).
    ///
    /// For the document ingest walk, which asks it on its own author-stamped
    /// transaction about the paper row it just got or created in the ingest's
    /// scope, to find the ids an ingest of the same document in the same scope
    /// recorded before ids became scope-derived
    /// (`epigraph_ingest::document::adopt_recorded_ids`). Only ingest-written
    /// edges count: `paper -asserts->` is refused on every application edge
    /// write, and the marker ([`crate::repos::ingest_written`]) is what says
    /// the walk wrote it. Row security on the caller's connection decides
    /// which edges and claim rows are seen; the paper is the caller's own
    /// in-scope row, and every id returned is one an earlier ingest of it
    /// already reported to that scope.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(conn))]
    pub async fn asserted_claims_conn(
        conn: &mut sqlx::PgConnection,
        paper_id: Uuid,
    ) -> Result<Vec<AssertedClaim>, DbError> {
        // Runtime-checked, not `query!`: see `get_or_create`.
        let sql = format!(
            "SELECT DISTINCT e.target_id, c.content_hash \
               FROM edges e \
               LEFT JOIN claims c ON c.id = e.target_id \
              WHERE e.source_id = $1 \
                AND e.source_type = 'paper' \
                AND e.target_type = 'claim' \
                AND e.relationship = 'asserts' \
                AND (c.id IS NULL OR {counts}) \
                AND {in_force} \
                AND {marked}",
            counts = write_sees_sql("c"),
            in_force = crate::repos::edge::EDGE_IN_FORCE,
            marked = crate::repos::ingest_written::ingest_written_edge_sql("e"),
        );
        let rows: Vec<AssertedClaim> = sqlx::query_as(&sql)
            .bind(paper_id)
            .fetch_all(&mut *conn)
            .await?;
        Ok(rows)
    }

    /// The claims the group `owner_group_id` itself owns, NON-PUBLIC, that
    /// hold one of `ids` or one of the stored hashes `hashes`, oldest first,
    /// each with its stored `content_hash`.
    ///
    /// For the document ingest walk, which asks it on its own author-stamped
    /// transaction with the GLOBAL plan's ids and stored hashes of the document
    /// it is about to write in `owner_group_id`'s non-public scope (backlog
    /// 8f56a641): the rows that group's earlier ingest of the same text wrote
    /// under global ids, before ids were scope-derived, so the re-ingest
    /// converges on them instead of writing scoped duplicates. It covers what
    /// [`Self::asserted_claims_conn`] cannot: an ingest from before migration
    /// 246, whose `papers` row was backfilled PUBLIC, so the group's own
    /// in-scope paper row is new and asserts nothing.
    ///
    /// The scope is the SQL itself, not only row security (the operator CLI's
    /// maintenance pool bypasses it): `owner_group_id = $1` keeps every other
    /// group's row out, and `visibility <> 'public'` keeps out the group's own
    /// PUBLIC rows (a public ingest's claims are owned by its author's group
    /// too, and a later non-public ingest must not fold into them). Oldest
    /// first, so a hash two rows share resolves to the same row every time.
    /// A row waiting for a review this session could give (migration 417) comes
    /// after every committed one; every other candidate is left out.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(conn, ids, hashes))]
    pub async fn own_group_legacy_claims_conn(
        conn: &mut sqlx::PgConnection,
        owner_group_id: Uuid,
        ids: &[Uuid],
        hashes: &[Vec<u8>],
    ) -> Result<Vec<AssertedClaim>, DbError> {
        if ids.is_empty() && hashes.is_empty() {
            return Ok(Vec::new());
        }
        // Runtime-checked, not `query!`: see `get_or_create`.
        let rows: Vec<AssertedClaim> = sqlx::query_as(&format!(
            "SELECT c.id, c.content_hash \
               FROM claims c \
              WHERE c.owner_group_id = $1 \
                AND c.visibility::text <> 'public' \
                AND (c.id = ANY($2) OR c.content_hash = ANY($3)) \
                AND {} \
              ORDER BY (c.candidate_state <> 'committed'), c.created_at, c.id",
            write_sees_sql("c")
        ))
        .bind(owner_group_id)
        .bind(ids)
        .bind(hashes)
        .fetch_all(&mut *conn)
        .await?;
        Ok(rows)
    }

    /// What the PUBLIC `papers` row of the same document key as `paper_id`
    /// asserts, through in-force ingest-written `asserts` edges, kept to the
    /// rows the group `owner_group_id` may converge onto: its own and public
    /// ones, each with its stored `content_hash`, oldest first. Empty unless
    /// that public row asserts at least one NON-PUBLIC row `owner_group_id`
    /// owns.
    ///
    /// For the document ingest walk, after [`Self::asserted_claims_conn`] and
    /// [`Self::own_group_legacy_claims_conn`], on its own author-stamped
    /// transaction, with `paper_id` its in-scope (group) row (backlog
    /// 8f56a641). Before migration 246 a document had ONE `papers` row, which
    /// 246 made public: a group's pre-246 non-public ingest recorded its
    /// claims there, including atoms it converged onto an existing PUBLIC row
    /// with the same text. Those are the document's recorded ids; reading
    /// them is a lookup by the document's record, not by text.
    ///
    /// The gate (the public row asserts one of the group's own non-public
    /// rows) is what says the group's earlier ingest wrote through that row; a
    /// document only ever ingested publicly gives nothing, so a group's first
    /// non-public ingest of it still writes its own claims. Another group's
    /// non-public row is never returned. Both are in the SQL, not only row
    /// security (the operator CLI's maintenance pool bypasses it).
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(conn))]
    pub async fn public_twin_recorded_claims_conn(
        conn: &mut sqlx::PgConnection,
        paper_id: Uuid,
        owner_group_id: Uuid,
    ) -> Result<Vec<AssertedClaim>, DbError> {
        // Runtime-checked, not `query!`: see `get_or_create`.
        let sql = format!(
            "WITH twin AS ( \
                 SELECT p.id FROM papers p \
                   JOIN papers mine ON mine.id = $1 \
                  WHERE p.doi = mine.doi \
                    AND p.visibility = 'public' \
                    AND p.id <> mine.id \
             ), recorded AS ( \
                 SELECT c.id, c.content_hash, c.created_at, c.visibility::text AS vis, \
                        c.owner_group_id \
                   FROM edges e \
                   JOIN twin ON twin.id = e.source_id \
                   JOIN claims c ON c.id = e.target_id \
                  WHERE e.source_type = 'paper' \
                    AND e.target_type = 'claim' \
                    AND e.relationship = 'asserts' \
                    AND {counts} \
                    AND {in_force} \
                    AND {marked} \
             ) \
             SELECT DISTINCT r.id, r.content_hash, r.created_at \
               FROM recorded r \
              WHERE (r.vis = 'public' OR r.owner_group_id = $2) \
                AND EXISTS (SELECT 1 FROM recorded g \
                             WHERE g.owner_group_id = $2 AND g.vis <> 'public') \
              ORDER BY r.created_at, r.id",
            counts = write_sees_sql("c"),
            in_force = crate::repos::edge::EDGE_IN_FORCE,
            marked = crate::repos::ingest_written::ingest_written_edge_sql("e"),
        );
        // The third column is the ORDER BY key `SELECT DISTINCT` must project.
        type Row = (Uuid, Option<Vec<u8>>, Option<chrono::DateTime<chrono::Utc>>);
        let rows: Vec<Row> = sqlx::query_as(&sql)
            .bind(paper_id)
            .bind(owner_group_id)
            .fetch_all(&mut *conn)
            .await?;
        Ok(rows.into_iter().map(|(id, hash, _)| (id, hash)).collect())
    }

    /// Which of the claims `claim_ids` a paper row asserts, each with that
    /// row's document key: `(claim id, papers.doi)`. Only rows a write declared
    /// with `decl` may build on: the public ones, and for a non-public `decl`
    /// its owner group's too.
    ///
    /// For the document ingest walk, which asks it with the ids its document
    /// would have had before the document key was part of them (backlog
    /// 216db143), and keeps the ones recorded under the same document's key.
    /// Unlike [`Self::asserted_claims_conn`] it counts EVERY `asserts` edge:
    /// one written before the ingest marker existed (198 left those unmarked)
    /// and a retracted one both say the id was recorded, and missing either
    /// would write the document's claims a second time. That is safe because
    /// the answer only chooses between two ids of the caller's own plan.
    /// The key is returned, not compared, because a document's rows can hold
    /// it under several spellings.
    ///
    /// # Errors
    /// `DbError::InvalidData` for an undeclared `decl`; `DbError::QueryFailed`
    /// if the query fails.
    #[instrument(skip(conn, claim_ids))]
    pub async fn recorded_under_keys_conn(
        conn: &mut sqlx::PgConnection,
        claim_ids: &[Uuid],
        decl: epigraph_core::TenancyDecl,
    ) -> Result<Vec<(Uuid, String)>, DbError> {
        let (visibility, owner) = declared(decl)?;
        // Runtime-checked, not `query!`: see `get_or_create`.
        let rows: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT DISTINCT e.target_id, p.doi \
               FROM edges e \
               JOIN papers p ON p.id = e.source_id \
              WHERE e.target_id = ANY($1) \
                AND e.source_type = 'paper' \
                AND e.target_type = 'claim' \
                AND e.relationship = 'asserts' \
                AND (p.visibility = 'public' \
                     OR ($2::text <> 'public' AND p.owner_group_id = $3))",
        )
        .bind(claim_ids)
        .bind(visibility)
        .bind(owner)
        .fetch_all(&mut *conn)
        .await?;
        Ok(rows)
    }

    /// Returns true if the paper has any outgoing `processed_by` edge whose
    /// `properties.pipeline` matches `pipeline_version`. Used as the
    /// re-ingestion version gate by hierarchical ingestion.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn has_processed_by_edge<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        paper_id: Uuid,
        pipeline_version: &str,
    ) -> Result<bool, DbError> {
        // MACRO SITE — the static three-bind spelling; `sqlx::query!` cannot be
        // spliced. See `ClaimRepository::get_by_id`.
        let row = sqlx::query!(
            r#"
            SELECT 1 AS exists_marker
            FROM edges
            WHERE source_id = $1
              AND source_type = 'paper'
              AND relationship = 'processed_by'
              AND properties ->> 'pipeline' = $2
              AND ($3::bool OR visibility = 'public'
                   OR (owner_group_id = ANY($4::uuid[])
                       AND (co_owner_group_id IS NULL
                            OR co_owner_group_id = ANY($4::uuid[]))))
            LIMIT 1
            "#,
            paper_id,
            pipeline_version,
            viewer.bypass_bind(),
            viewer.group_bind().unwrap_or(&[]),
        )
        .fetch_optional(executor)
        .await?;
        Ok(row.is_some())
    }

    /// Every pipeline stamp in the `base` FAMILY that a visible `processed_by`
    /// edge from `paper_id` carries: `base` itself and each chunked
    /// `base:ch{n}` stamp, sorted.
    ///
    /// Backlog 02653c4a (G8). The ingest tools stamp `processed_by` with
    /// `ingestion.rs::effective_pipeline_version`, which appends `:ch{n}` for a
    /// chunked (per-chapter) ingest. A pre-flight that asks only for the bare
    /// `base` stamp therefore reported `already_ingested: false` for a document
    /// ingested chapter by chapter. This is the read that answers "has ANY
    /// ingest of this document at this pipeline landed, and which?".
    ///
    /// Deliberately NOT a replacement for [`Self::has_processed_by_edge`]: an
    /// exact-stamp check is how a caller asks about ONE chunk, and a family
    /// match would let chapter 1's stamp answer for chapter 2. Each chunk
    /// writes its own stamp
    /// ([`crate::EdgeRepository::create_processed_by_stamp_if_absent_conn`]),
    /// so both reads see every chunk that landed.
    ///
    /// `starts_with`, not `LIKE`: the stamp contains `_`, a `LIKE` wildcard.
    /// Edge visibility is the co-owner-aware `EDGE_VISIBILITY` predicate.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn processed_by_pipelines_in_family<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        paper_id: Uuid,
        base: &str,
    ) -> Result<Vec<String>, DbError> {
        let sql = viewer.splice(
            "SELECT DISTINCT e.properties ->> 'pipeline' AS pipeline \
             FROM edges e \
             WHERE e.source_id = $1 \
               AND e.source_type = 'paper' \
               AND e.relationship = 'processed_by' \
               AND (e.properties ->> 'pipeline' = $2 \
                    OR starts_with(e.properties ->> 'pipeline', $2 || ':ch')) \
               /* {EDGE_VISIBILITY:e} */ \
             ORDER BY 1",
            3,
        );
        let mut q = sqlx::query_scalar::<_, String>(&sql)
            .bind(paper_id)
            .bind(base);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// Count the claims this paper asserts: its in-force, ingest-written
    /// (`crate::ingest_written_edge_sql`) `paper -asserts-> claim` edges,
    /// each claim once (every principal whose ingest of the paper asserts a
    /// claim keeps an edge of its own, `crate::ingest_written`, so one claim
    /// can carry several). An assertion written any other way (by hand,
    /// before the marker existed) is not the ingest's and is not counted.
    ///
    /// This alone under-counts a partially-ingested paper: `do_ingest_document`
    /// / `do_ingest_document_spine` label every claim `doi:<doi>` *before*
    /// writing that claim's `asserts` edge (evidence + reasoning-trace writes
    /// sit in between), so a crash or error mid-loop can leave claims with the
    /// doi label but no edge yet. Callers that need an accurate "has this DOI
    /// landed in the graph at all?" probe must combine this with
    /// [`Self::count_claims_by_doi_label`] (see `query_paper`) — trusting this
    /// alone as a duplicate-ingestion gate is the write-order race behind
    /// backlog 7c6ce1b3-b372-4727-a510-43e63001bf18 (the specific claims that
    /// prompted that report predate the `doi:<doi>` label entirely and were
    /// resolved separately by a full re-ingestion; this closes the gap for
    /// future partial ingestions under the current write order).
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn count_asserted_claims<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        paper_id: Uuid,
    ) -> Result<i64, DbError> {
        // Static three-bind spelling (runtime form: the ingest-written
        // predicate is spliced from `ingest_written`, the one place it is
        // defined).
        let sql = format!(
            "SELECT COUNT(DISTINCT e.target_id) \
               FROM edges e \
              WHERE e.source_id = $1 \
                AND e.source_type = 'paper' \
                AND e.target_type = 'claim' \
                AND e.relationship = 'asserts' \
                AND {marked} \
                AND {in_force} \
                AND ($2::bool OR e.visibility = 'public' \
                     OR (e.owner_group_id = ANY($3::uuid[]) \
                         AND (e.co_owner_group_id IS NULL \
                              OR e.co_owner_group_id = ANY($3::uuid[]))))",
            marked = crate::repos::ingest_written::ingest_written_edge_sql("e"),
            in_force = crate::repos::edge::EDGE_IN_FORCE,
        );
        let count: i64 = sqlx::query_scalar(&sql)
            .bind(paper_id)
            .bind(viewer.bypass_bind())
            .bind(viewer.group_bind().unwrap_or(&[]))
            .fetch_one(executor)
            .await?;
        Ok(count)
    }

    /// Count current claims labelled `doi:<doi>`, independent of whether a
    /// `paper -asserts-> claim` edge exists yet for them.
    ///
    /// Every claim written by `do_ingest_document` / `do_ingest_document_spine`
    /// picks up this label as soon as the claim row itself is created — ahead
    /// of the `asserts` edge, which lands only after evidence + reasoning-trace
    /// writes succeed. This makes the label a more direct "does this DOI have
    /// node presence in the graph?" signal than the edge-based count, and is
    /// what `query_paper` uses to avoid mis-reporting `claim_count=0` for a
    /// paper that was partially ingested.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn count_claims_by_doi_label<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        doi: &str,
    ) -> Result<i64, DbError> {
        let label = format!("doi:{doi}");
        // MACRO SITE — static three-bind spelling. A count is still a
        // disclosure: it says how much of a DOI landed in a tenant the caller
        // cannot read.
        let row = sqlx::query!(
            r#"
            SELECT COUNT(*) AS "count!"
            FROM claims
            WHERE is_current
              AND labels @> ARRAY[$1]::text[]
              AND ($2::bool OR visibility = 'public' OR owner_group_id = ANY($3::uuid[]))
            "#,
            label,
            viewer.bypass_bind(),
            viewer.group_bind().unwrap_or(&[]),
        )
        .fetch_one(executor)
        .await?;
        Ok(row.count)
    }

    /// The paper's authors as a reader sees them: every in-force,
    /// ingest-written (`crate::ingest_written_edge_sql`) `agent -authored->
    /// paper` edge `viewer` may read, in the extraction's
    /// order (`properties.position`, then age), each with what the edge
    /// records. A RETRACTED authorship (an author the operator CLI replaced)
    /// is not listed. An authorship an ingester asserted for someone it
    /// neither is nor operates is listed with `pending_countersign: true` and
    /// the ingester ([`AUTHORED_PENDING_KEY`], [`AUTHORED_INGESTED_BY_KEY`]),
    /// never as a plain author: the same predicate the agent card counts by
    /// ([`crate::agent_lookup::authorship_pending_sql`]).
    ///
    /// One row per author and INGEST PRINCIPAL: every principal whose ingest
    /// names an author keeps an edge of its own (`crate::ingest_written`), and
    /// where one principal has several in-force edges for one author (two rows
    /// of a document merged into one) the author is listed from the edge not
    /// awaiting countersignature, then the oldest. An author two principals'
    /// ingests named is listed once per principal, each row
    /// with its own `written_by`. A reader groups by `written_by`; it never
    /// shows one principal's rows beside another's claims.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn list_authors<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        paper_id: Uuid,
    ) -> Result<Vec<PaperAuthorListing>, DbError> {
        Self::author_listing(executor, viewer, paper_id, None, None).await
    }

    /// The authorships ONE ingest principal's document ingest wrote for the
    /// paper (their ingest-written marker names `ingested_by`), as
    /// [`Self::list_authors`] lists them, at most `limit` rows: that
    /// principal's author list, which goes with that principal's claims
    /// ([`Self::list_asserted_claims_by`]) and never with another's.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn list_authors_by<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        paper_id: Uuid,
        ingested_by: Uuid,
        limit: i64,
    ) -> Result<Vec<PaperAuthorListing>, DbError> {
        Self::author_listing(executor, viewer, paper_id, Some(ingested_by), Some(limit)).await
    }

    /// [`Self::list_authors`] / [`Self::list_authors_by`]: `ingested_by`
    /// `None` lists every principal's rows, `limit` `None` no cap (`LIMIT
    /// NULL`).
    async fn author_listing<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        paper_id: Uuid,
        ingested_by: Option<Uuid>,
        limit: Option<i64>,
    ) -> Result<Vec<PaperAuthorListing>, DbError> {
        let sql = viewer.splice(
            &format!(
                "SELECT d.agent, d.name, d.position, d.role, d.affiliations, \
                        d.pending, d.ingested_by, d.written_by \
                   FROM (SELECT DISTINCT ON (e.source_id, {written_by}) \
                                {columns}, {pos}, e.created_at, e.id \
                           FROM edges e \
                           JOIN agents a ON a.id = e.source_id \
                          WHERE e.target_id = $1 AND {authored} \
                            AND ($2::text IS NULL OR {written_by} = $2::text) \
                            /* {{EDGE_VISIBILITY:e}} */ \
                          ORDER BY e.source_id, {written_by}, {pending}, \
                                   e.created_at, e.id) \
                        AS d(agent, name, position, role, affiliations, pending, \
                             ingested_by, written_by, pos, at, edge) \
                  ORDER BY d.pos NULLS LAST, d.at, d.edge \
                  LIMIT $3",
                columns = author_listing_columns(),
                authored = authored_in_force_readable(),
                pos = AUTHOR_LISTING_POSITION,
                pending = crate::agent_lookup::authorship_pending_sql("e"),
                written_by = crate::repos::ingest_written::ingest_written_by_sql("e"),
            ),
            4,
        );
        let mut q = sqlx::query_as::<_, AuthorListingRow>(&sql)
            .bind(paper_id)
            .bind(ingested_by.map(|u| u.to_string()))
            .bind(limit);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor)
            .await?
            .into_iter()
            .map(author_listing)
            .collect())
    }

    /// The authors of several papers in ONE read, bounded in SQL, as the
    /// INGESTS named in `writers` wrote them: at most `per_paper` authors of
    /// each paper (under [`Self::list_authors`]'s predicate), plus whether
    /// more exist. Papers with no listed author are absent from the map. For
    /// a reader that lists several documents' authors at once (a claim's
    /// provenance block), so neither the number of papers nor the length of
    /// an author list turns one read into an unbounded one.
    ///
    /// Each principal's ingest keeps its own authorship rows
    /// (`crate::ingest_written`), so a paper's authors are a set of words,
    /// one per ingest principal. `writers` names, per paper, the principals
    /// whose rows this read takes, as `(paper, principal, rank)`: only a row
    /// whose ingest-written marker's `by` is one of the paper's writers is
    /// listed (compared as text, so a malformed marker matches nothing). An
    /// author is listed ONCE: from its recorded row if it has one (below),
    /// else from the lowest-ranked writer's row, a row not awaiting
    /// countersignature before one that is, then the oldest.
    ///
    /// `recorded` names the authorships a reader takes from a record rather
    /// than from the edges alone, as `(paper, author, principal)`: a claim's
    /// creating ingest records its document's authors
    /// (`crate::ClaimIngestRecord::authors`), and the row that backs a
    /// recorded author is that SAME principal's own row, never another
    /// ingest's row of the same author. Each listed author carries whether it
    /// was listed from a recorded row; those are listed FIRST (then position
    /// order), so authorships other ingests wrote, however many and wherever
    /// they sort, can never push a recorded author out of the `per_paper`
    /// window.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer, writers, recorded))]
    pub async fn list_authors_bounded<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        paper_ids: &[Uuid],
        per_paper: i64,
        writers: &[(Uuid, Uuid, i32)],
        recorded: &[(Uuid, Uuid, Uuid)],
    ) -> Result<BoundedAuthorListings, DbError> {
        let mut out = BoundedAuthorListings::new();
        if paper_ids.is_empty() || per_paper <= 0 || writers.is_empty() {
            return Ok(out);
        }
        let written_by = crate::repos::ingest_written::ingest_written_by_sql("e");
        let in_record = format!(
            "EXISTS (SELECT 1 FROM unnest($3::uuid[], $4::uuid[], $5::uuid[]) AS r(p, a, w) \
              WHERE r.p = p.id AND r.a = e.source_id AND r.w::text = {written_by})"
        );
        let sql = viewer.splice(
            &format!(
                "SELECT p.id, x.* \
                   FROM unnest($1::uuid[]) AS p(id) \
                  CROSS JOIN LATERAL ( \
                        SELECT d.*, \
                               row_number() OVER (ORDER BY d.in_record DESC, \
                                                  d.pos NULLS LAST, d.at, d.eid) \
                                   AS listing_rank \
                          FROM ( \
                                SELECT DISTINCT ON (e.source_id) \
                                       {columns}, {in_record} AS in_record, \
                                       {pos} AS pos, e.created_at AS at, e.id AS eid \
                                  FROM edges e \
                                  JOIN agents a ON a.id = e.source_id \
                                  JOIN unnest($6::uuid[], $7::uuid[], $8::int[]) \
                                       AS w(p, by, rank) \
                                    ON w.p = p.id AND w.by::text = {written_by} \
                                 WHERE e.target_id = p.id AND {authored} \
                                   /* {{EDGE_VISIBILITY:e}} */ \
                                 ORDER BY e.source_id, {in_record} DESC, w.rank, \
                                          {pending}, e.created_at, e.id) d \
                         ORDER BY d.in_record DESC, d.pos NULLS LAST, d.at, d.eid \
                         LIMIT $2) x \
                  ORDER BY p.id, x.listing_rank",
                columns = author_listing_columns(),
                authored = authored_in_force_readable(),
                pos = AUTHOR_LISTING_POSITION,
                pending = crate::agent_lookup::authorship_pending_sql("e"),
            ),
            9,
        );
        type Row = (
            Uuid,
            Uuid,
            Option<String>,
            Option<i64>,
            String,
            serde_json::Value,
            bool,
            Option<String>,
            Option<String>,
            bool,
            Option<i64>,
            chrono::DateTime<chrono::Utc>,
            Uuid,
            i64,
        );
        let mut q = sqlx::query_as::<_, Row>(&sql)
            .bind(paper_ids)
            .bind(per_paper.saturating_add(1))
            .bind(recorded.iter().map(|(p, _, _)| *p).collect::<Vec<Uuid>>())
            .bind(recorded.iter().map(|(_, a, _)| *a).collect::<Vec<Uuid>>())
            .bind(recorded.iter().map(|(_, _, w)| *w).collect::<Vec<Uuid>>())
            .bind(writers.iter().map(|(p, _, _)| *p).collect::<Vec<Uuid>>())
            .bind(writers.iter().map(|(_, w, _)| *w).collect::<Vec<Uuid>>())
            .bind(writers.iter().map(|(_, _, r)| *r).collect::<Vec<i32>>());
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let limit = usize::try_from(per_paper).unwrap_or(usize::MAX);
        for (paper, a, name, pos, role, aff, pending, by, written, in_record, ..) in
            q.fetch_all(executor).await?
        {
            let entry = out.entry(paper).or_default();
            if entry.0.len() < limit {
                entry.0.push((
                    author_listing((a, name, pos, role, aff, pending, by, written)),
                    in_record,
                ));
            } else {
                entry.1 = true;
            }
        }
        Ok(out)
    }

    /// List claim summaries asserted by this paper — one page of `limit` rows
    /// starting at `offset` — reached via its ingest-written
    /// `paper -asserts-> claim` edges (as [`Self::count_asserted_claims`]).
    /// Ordered by claim `created_at` ascending (ingest order), with an `id`
    /// tiebreaker so `LIMIT`/`OFFSET` paging is stable across the many claims
    /// a single ingestion writes with an identical timestamp.
    ///
    /// Returns `(id, content, truth_value, agent_id, content_hash, created_at,
    /// is_current, supersedes)` per claim — the shape `query_paper` needs for
    /// `ClaimResponse`.
    ///
    /// There is deliberately NO `is_current` filter: a superseded claim the
    /// paper asserted is still on the page, and `query_paper`'s `has_more`
    /// ("a short page is the end of the set") is computed over exactly this
    /// row set. The row's real retirement state is projected instead, so the
    /// caller can report it rather than claim every asserted row is current
    /// (drain unit U008, backlog `1e6efd2d` residual).
    ///
    /// `offset` exists because `query_paper` previously hardcoded
    /// `limit = 100` with no way to reach claim 101, and the resulting
    /// single-shot response exceeded the MCP tool output token limit on dense
    /// paper subgraphs (backlog `0e6ec456`). Pair it with
    /// [`Self::count_asserted_claims`] so a caller can tell a full page from
    /// the end of the set.
    ///
    /// Each claim once (`SELECT DISTINCT`): every principal whose ingest of
    /// the paper asserts a claim keeps an edge of its own.
    ///
    /// Uses the runtime `query_as` form (no compile-time `.sqlx` cache entry),
    /// so adding `OFFSET` (or the ingest-written predicate) needs no
    /// `cargo sqlx prepare`.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn list_asserted_claims<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        paper_id: Uuid,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<AssertedClaimRow>, DbError> {
        #[derive(sqlx::FromRow)]
        struct Row {
            id: Uuid,
            content: String,
            truth_value: f64,
            agent_id: Uuid,
            content_hash: Vec<u8>,
            created_at: chrono::DateTime<chrono::Utc>,
            is_current: bool,
            supersedes: Option<Uuid>,
        }

        let rows: Vec<Row> = sqlx::query_as(
            &r#"
            SELECT DISTINCT
                c.id,
                c.content,
                c.truth_value,
                c.agent_id,
                c.content_hash,
                c.created_at,
                COALESCE(c.is_current, true) AS is_current,
                c.supersedes
            FROM edges e
            JOIN claims c ON c.id = e.target_id
            WHERE e.source_id = $1
              AND e.source_type = 'paper'
              AND e.target_type = 'claim'
              AND e.relationship = 'asserts'
              AND __INGEST_WRITTEN__
              AND (e.valid_to IS NULL OR e.valid_to > now())
              AND ($4::bool OR e.visibility = 'public'
                   OR (e.owner_group_id = ANY($5::uuid[])
                       AND (e.co_owner_group_id IS NULL
                            OR e.co_owner_group_id = ANY($5::uuid[]))))
              AND ($4::bool OR c.visibility = 'public' OR c.owner_group_id = ANY($5::uuid[]))
            ORDER BY c.created_at ASC, c.id
            LIMIT $2 OFFSET $3
            "#
            .replace(
                "__INGEST_WRITTEN__",
                &crate::repos::ingest_written::ingest_written_edge_sql("e"),
            ),
        )
        .bind(paper_id) // $1
        .bind(limit) // $2
        .bind(offset) // $3
        // The STATIC three-bind visibility form, not `splice`: both binds are
        // unconditional, so `OFFSET $3` can sit ahead of them without the
        // arity of this statement depending on the viewer's shape. Renumbered
        // from HEAD's $3/$4 because the branch's new `offset` took $3 — left
        // as-is the bypass flag and the page offset would have shared a
        // placeholder, which typechecks and silently pages by a boolean.
        .bind(viewer.bypass_bind()) // $4
        .bind(viewer.group_bind().unwrap_or(&[])) // $5
        .fetch_all(executor)
        .await?;
        rows.into_iter()
            .map(|r| {
                let content_hash: [u8; 32] =
                    r.content_hash
                        .as_slice()
                        .try_into()
                        .map_err(|_| DbError::InvalidData {
                            reason: format!(
                                "claim {} has content_hash of length {} (expected 32)",
                                r.id,
                                r.content_hash.len()
                            ),
                        })?;
                Ok(AssertedClaimRow {
                    id: r.id,
                    content: r.content,
                    truth_value: r.truth_value,
                    agent_id: r.agent_id,
                    content_hash,
                    created_at: r.created_at,
                    is_current: r.is_current,
                    supersedes: r.supersedes,
                })
            })
            .collect()
    }

    /// The ingest principals whose document ingest of the paper wrote an
    /// in-force, ingest-written edge `viewer` may read (a `paper -asserts->
    /// claim` or an `agent -authored-> paper`, each marked with the
    /// principal's `by`), oldest first, at most `limit`. Each principal is one
    /// ingest of the paper as its readers see it: its authors
    /// ([`Self::list_authors_by`]) go with its claims
    /// ([`Self::list_asserted_claims_by`]), never with another principal's.
    /// One principal's several ingests of the same document are one
    /// principal (the writer keeps one row of a fact per principal).
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn ingest_principals<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        paper_id: Uuid,
        limit: i64,
    ) -> Result<Vec<PaperIngestPrincipal>, DbError> {
        // Static three-bind spelling: every bind is unconditional.
        let sql = format!(
            "SELECT k.by::uuid, k.first_at \
               FROM (SELECT {by} AS by, min(e.created_at) AS first_at \
                       FROM edges e \
                      WHERE ((e.source_id = $1 AND e.source_type = 'paper' \
                              AND e.target_type = 'claim' AND e.relationship = 'asserts') \
                          OR (e.target_id = $1 AND e.target_type = 'paper' \
                              AND e.source_type = 'agent' AND e.relationship = 'authored')) \
                        AND {in_force} \
                        AND {marked} \
                        AND {by} ~ '^[0-9a-fA-F]{{8}}-([0-9a-fA-F]{{4}}-){{3}}[0-9a-fA-F]{{12}}$' \
                        AND ($2::bool OR e.visibility = 'public' \
                             OR (e.owner_group_id = ANY($3::uuid[]) \
                                 AND (e.co_owner_group_id IS NULL \
                                      OR e.co_owner_group_id = ANY($3::uuid[])))) \
                      GROUP BY 1) k \
              ORDER BY k.first_at, k.by \
              LIMIT $4",
            by = crate::repos::ingest_written::ingest_written_by_sql("e"),
            in_force = crate::repos::edge::EDGE_IN_FORCE,
            marked = crate::repos::ingest_written::ingest_written_edge_sql("e"),
        );
        let rows: Vec<(Uuid, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(&sql)
            .bind(paper_id)
            .bind(viewer.bypass_bind())
            .bind(viewer.group_bind().unwrap_or(&[]))
            .bind(limit)
            .fetch_all(executor)
            .await?;
        Ok(rows
            .into_iter()
            .map(|(ingested_by, first_written_at)| PaperIngestPrincipal {
                ingested_by,
                first_written_at,
            })
            .collect())
    }

    /// The provenance half of the predicate [`Self::count_asserted_claims_by`]
    /// and [`Self::list_asserted_claims_by`] share, over `e` (the assertion):
    /// the in-force, ingest-written `paper -asserts-> claim` edge whose marker
    /// names `$2` (the principal, text), from paper `$1`. Each caller spells
    /// the same static visibility predicate (`$3` bypass, `$4` groups) over
    /// `e` and `c` inline in its own SQL, so count and page stay one set.
    fn asserted_by_predicate() -> String {
        format!(
            "e.source_id = $1 AND e.source_type = 'paper' \
             AND e.target_type = 'claim' AND e.relationship = 'asserts' \
             AND {in_force} AND {marked} AND {by} = $2::text",
            in_force = crate::repos::edge::EDGE_IN_FORCE,
            marked = crate::repos::ingest_written::ingest_written_edge_sql("e"),
            by = crate::repos::ingest_written::ingest_written_by_sql("e"),
        )
    }

    /// Count the claims ONE ingest principal's document ingest of the paper
    /// asserts (its own in-force, ingest-written `paper -asserts-> claim`
    /// edges), each once. In step with [`Self::list_asserted_claims_by`]
    /// (one predicate), so a pager can tell a full page from the end.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn count_asserted_claims_by<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        paper_id: Uuid,
        ingested_by: Uuid,
    ) -> Result<i64, DbError> {
        // Static four-bind spelling over the assertion and the claim; the
        // same predicate as `list_asserted_claims_by`.
        let sql = format!(
            "SELECT COUNT(DISTINCT c.id) FROM edges e JOIN claims c ON c.id = e.target_id \
              WHERE {pred} \
                AND ($3::bool OR e.visibility = 'public' \
                     OR (e.owner_group_id = ANY($4::uuid[]) \
                         AND (e.co_owner_group_id IS NULL \
                              OR e.co_owner_group_id = ANY($4::uuid[])))) \
                AND ($3::bool OR c.visibility = 'public' OR c.owner_group_id = ANY($4::uuid[]))",
            pred = Self::asserted_by_predicate(),
        );
        let count: i64 = sqlx::query_scalar(&sql)
            .bind(paper_id)
            .bind(ingested_by.to_string())
            .bind(viewer.bypass_bind())
            .bind(viewer.group_bind().unwrap_or(&[]))
            .fetch_one(executor)
            .await?;
        Ok(count)
    }

    /// One page of the claims ONE ingest principal's document ingest of the
    /// paper asserts ([`Self::count_asserted_claims_by`]'s set, oldest
    /// first), each with whether THAT ingest created it: its own
    /// ingest-written, in-force `ingested_claim` record says so and names the
    /// claim's filer (the rule `crate::ClaimIngestRepository::for_claims`
    /// reads the creator by). Another principal's ingest of the same document
    /// is never on this page.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the query fails, and
    /// `DbError::InvalidData` for a stored hash that is not 32 bytes.
    #[instrument(skip(executor, viewer))]
    pub async fn list_asserted_claims_by<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        paper_id: Uuid,
        ingested_by: Uuid,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<IngestAssertedClaimRow>, DbError> {
        #[derive(sqlx::FromRow)]
        struct Row {
            id: Uuid,
            content: String,
            truth_value: f64,
            agent_id: Uuid,
            content_hash: Vec<u8>,
            created_at: chrono::DateTime<chrono::Utc>,
            is_current: bool,
            supersedes: Option<Uuid>,
            created_claim: bool,
        }
        let sql = format!(
            "SELECT DISTINCT c.id, c.content, c.truth_value, c.agent_id, c.content_hash, \
                    c.created_at, COALESCE(c.is_current, true) AS is_current, c.supersedes, \
                    EXISTS (SELECT 1 FROM edges r \
                             WHERE r.source_id = $1 AND r.source_type = 'paper' \
                               AND r.target_id = c.id AND r.target_type = 'claim' \
                               AND r.relationship = '{rel}' \
                               AND {in_force_r} AND {marked_r} AND {by_r} = $2::text \
                               AND r.properties ->> '{rec_by}' = $2::text \
                               AND COALESCE(r.properties ->> '{created}' = 'true', false) \
                               AND c.agent_id::text = $2::text \
                               AND ($3::bool OR r.visibility = 'public' \
                                    OR (r.owner_group_id = ANY($4::uuid[]) \
                                        AND (r.co_owner_group_id IS NULL \
                                             OR r.co_owner_group_id = ANY($4::uuid[]))))) \
                        AS created_claim \
               FROM edges e JOIN claims c ON c.id = e.target_id \
              WHERE {pred} \
                AND ($3::bool OR e.visibility = 'public' \
                     OR (e.owner_group_id = ANY($4::uuid[]) \
                         AND (e.co_owner_group_id IS NULL \
                              OR e.co_owner_group_id = ANY($4::uuid[])))) \
                AND ($3::bool OR c.visibility = 'public' OR c.owner_group_id = ANY($4::uuid[])) \
              ORDER BY c.created_at ASC, c.id \
              LIMIT $5 OFFSET $6",
            rel = crate::INGEST_RECORD_RELATIONSHIP,
            rec_by = crate::INGESTED_BY_PROPERTY,
            created = crate::CREATED_CLAIM_PROPERTY,
            in_force_r = crate::repos::edge::EDGE_IN_FORCE.replace("e.", "r."),
            marked_r = crate::repos::ingest_written::ingest_written_edge_sql("r"),
            by_r = crate::repos::ingest_written::ingest_written_by_sql("r"),
            pred = Self::asserted_by_predicate(),
        );
        let rows: Vec<Row> = sqlx::query_as(&sql)
            .bind(paper_id) // $1
            .bind(ingested_by.to_string()) // $2
            .bind(viewer.bypass_bind()) // $3
            .bind(viewer.group_bind().unwrap_or(&[])) // $4
            .bind(limit) // $5
            .bind(offset) // $6
            .fetch_all(executor)
            .await?;
        rows.into_iter()
            .map(|r| {
                let content_hash: [u8; 32] =
                    r.content_hash
                        .as_slice()
                        .try_into()
                        .map_err(|_| DbError::InvalidData {
                            reason: format!(
                                "claim {} has content_hash of length {} (expected 32)",
                                r.id,
                                r.content_hash.len()
                            ),
                        })?;
                Ok(IngestAssertedClaimRow {
                    claim: AssertedClaimRow {
                        id: r.id,
                        content: r.content,
                        truth_value: r.truth_value,
                        agent_id: r.agent_id,
                        content_hash,
                        created_at: r.created_at,
                        is_current: r.is_current,
                        supersedes: r.supersedes,
                    },
                    created_claim: r.created_claim,
                })
            })
            .collect()
    }

    /// The in-force `authored` edges into `paper_id` that `viewer` may read,
    /// one per (agent, edge), by `position` then age: who a document ingest
    /// finds already attached when it attaches its own authors (backlog
    /// 94cc12db). Runs on the ingest's own author-stamped connection, so row
    /// security answers as well as the spliced predicate.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn author_edges_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        paper_id: Uuid,
    ) -> Result<Vec<PaperAuthorEdge>, DbError> {
        let sql = viewer.splice(
            &format!(
                "SELECT e.id, e.source_id, \
                        CASE WHEN e.properties ->> 'position' ~ '^[0-9]{{1,9}}$' \
                             THEN (e.properties ->> 'position')::bigint END, \
                        COALESCE(e.properties ->> '{explicit}' = 'true', false), \
                        e.properties ->> '{name}', \
                        {pending}, \
                        CASE WHEN {pending} THEN e.properties ->> '{ingested_by}' END, \
                        {written_by}, e.properties -> '{marker}' \
                   FROM edges e \
                  WHERE e.target_id = $1 AND e.target_type = 'paper' \
                    AND e.source_type = 'agent' AND e.relationship = 'authored' \
                    AND {in_force} \
                    /* {{EDGE_VISIBILITY:e}} */ \
                  ORDER BY 3 NULLS LAST, e.created_at, e.id",
                explicit = AUTHORED_EXPLICIT_KEY,
                name = AUTHORED_NAME_KEY,
                pending = crate::agent_lookup::authorship_pending_sql("e"),
                ingested_by = AUTHORED_INGESTED_BY_KEY,
                written_by = crate::repos::ingest_written::ingest_written_by_sql("e"),
                in_force = crate::repos::edge::EDGE_IN_FORCE,
                marker = crate::repos::ingest_written::INGEST_WRITTEN_PROPERTY,
            ),
            2,
        );
        type Row = (
            Uuid,
            Uuid,
            Option<i64>,
            bool,
            Option<String>,
            bool,
            Option<String>,
            Option<String>,
            Option<serde_json::Value>,
        );
        let mut q = sqlx::query_as::<_, Row>(&sql).bind(paper_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(&mut *conn)
            .await?
            .into_iter()
            .map(
                |(
                    edge_id,
                    agent_id,
                    position,
                    explicit,
                    author_name,
                    pending,
                    by,
                    written,
                    marker,
                )| {
                    let field = |f: &str| {
                        let value = marker.as_ref()?.get(f)?.as_str()?;
                        Some(value.to_string())
                    };
                    PaperAuthorEdge {
                        orcid: field(crate::repos::ingest_written::AUTHOR_ORCID_FIELD),
                        orcid_spelling: field(crate::repos::ingest_written::AUTHOR_SPELLING_FIELD),
                        recorded_name: field(crate::repos::ingest_written::AUTHOR_NAME_FIELD),
                        edge_id,
                        agent_id,
                        position,
                        explicit,
                        author_name,
                        pending,
                        ingested_by: by.and_then(|s| s.parse().ok()),
                        written_by: written.and_then(|s| s.parse().ok()),
                    }
                },
            )
            .collect())
    }

    /// The authors an OPERATOR REPLACEMENT removed from `paper_id`: agents
    /// with a retracted `authored` edge into the paper (retracted after it
    /// was written, never born retracted) whose removal the replacement
    /// itself recorded. The replacing author's own in-force, ingest-written
    /// `authored` edge into the paper names the removed agent
    /// ([`AUTHORED_REPLACES_KEY`]), which only the maintenance replacement
    /// writes; or, when that author already had an `authored` edge here, its
    /// separate [`crate::AUTHOR_REPLACEMENT_RELATIONSHIP`] record names it,
    /// counted while the SAME ingest's own `authored` edge of that author is
    /// in force (so a declined authorship ends both forms alike), the
    /// condition [`Self::recorded_author_replacements_conn`] counts it under:
    /// a record that reader does not count withholds no credit. A retraction
    /// nothing recorded, or one matched only by position or spelling, is no
    /// replacement and is not listed. The document walk's name path never
    /// credits a listed agent again.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn retracted_author_ids_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        paper_id: Uuid,
    ) -> Result<Vec<Uuid>, DbError> {
        let sql = viewer.splice(
            &format!(
                "SELECT DISTINCT e.source_id \
                   FROM edges e \
                  WHERE e.target_id = $1 AND e.target_type = 'paper' \
                    AND e.source_type = 'agent' AND e.relationship = 'authored' \
                    AND NOT {in_force} AND e.valid_to > e.created_at \
                    AND EXISTS (SELECT 1 FROM edges rp \
                                 WHERE rp.target_id = $1 AND rp.target_type = 'paper' \
                                   AND rp.source_type = 'agent' \
                                   AND {in_force_rp} AND {marked_rp} \
                                   AND rp.properties ->> '{replaces}' = e.source_id::text \
                                   AND (rp.relationship = 'authored' \
                                        OR (rp.relationship = '{record}' \
                                            AND EXISTS ( \
                                                SELECT 1 FROM edges ra \
                                                 WHERE ra.source_id = rp.source_id \
                                                   AND ra.source_type = 'agent' \
                                                   AND ra.target_id = $1 \
                                                   AND ra.target_type = 'paper' \
                                                   AND ra.relationship = 'authored' \
                                                   AND {in_force_ra} AND {marked_ra} \
                                                   AND {same_ingest} \
                                                   /* {{EDGE_VISIBILITY:ra}} */))) \
                                   /* {{EDGE_VISIBILITY:rp}} */) \
                    /* {{EDGE_VISIBILITY:e}} */",
                in_force = crate::repos::edge::EDGE_IN_FORCE,
                in_force_rp = crate::repos::edge::EDGE_IN_FORCE.replace("e.", "rp."),
                in_force_ra = crate::repos::edge::EDGE_IN_FORCE.replace("e.", "ra."),
                marked_ra = crate::repos::ingest_written::ingest_written_edge_sql("ra"),
                same_ingest = crate::repos::ingest_written::same_ingest_sql("ra", "rp"),
                record = crate::AUTHOR_REPLACEMENT_RELATIONSHIP,
                marked_rp = crate::repos::ingest_written::ingest_written_edge_sql("rp"),
                replaces = AUTHORED_REPLACES_KEY,
            ),
            2,
        );
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql).bind(paper_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(&mut *conn).await?)
    }

    /// The operator replacements of authors `creator`'s ingest RECORDED on
    /// `paper_id` (`recorded`, a claim's creation record), as `viewer` may
    /// read them: the same replacement [`Self::retracted_author_ids_conn`]
    /// reads, restricted to what a claim's `authored_by` may substitute.
    ///
    /// A pair `(replacing Y, replaced X)` is listed only when all of these
    /// hold, each on an edge the viewer can read:
    /// * X is in `recorded`, and `creator`'s own `authored` row of X on the
    ///   paper was retracted after it was written, with no in-force row of X
    ///   by `creator` left (X is no longer backed as a primary author);
    /// * Y's in-force, ingest-written `authored` row on the paper names X
    ///   under [`AUTHORED_REPLACES_KEY`], which only the maintenance
    ///   replacement writes, and was written by one of `writers` (the
    ///   ingests that recorded the claim through this document); or Y's
    ///   [`crate::AUTHOR_REPLACEMENT_RELATIONSHIP`] record there does (the
    ///   replacement found Y already an author and could not edit its signed
    ///   row), while the SAME ingest's own `authored` row of Y is in force;
    /// * Y's row was written at or after EVERY retraction of `creator`'s rows
    ///   of X: the replacement writes the key only once its own retraction
    ///   retracted X (in the same transaction, so at the same `now()`), so a
    ///   row written before X's latest retraction records an earlier state
    ///   (X restored and retracted again since) and is no replacement.
    ///
    /// Y's row may await Y's countersignature (the replacing ingest did not
    /// speak for Y): the reader still lists such an author as pending, never
    /// as primary. A `replaces_author` naming an author whose row is still in
    /// force, or one the record never named, is no replacement here.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn recorded_author_replacements_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        paper_id: Uuid,
        creator: Uuid,
        recorded: &[Uuid],
        writers: &[Uuid],
    ) -> Result<Vec<AuthorReplacement>, DbError> {
        if recorded.is_empty() || writers.is_empty() {
            return Ok(Vec::new());
        }
        let in_force =
            |alias: &str| crate::repos::edge::EDGE_IN_FORCE.replace("e.", &format!("{alias}."));
        let written = crate::repos::ingest_written::ingest_written_by_sql;
        let authored = |alias: &str| {
            format!(
                "{alias}.target_id = $1 AND {alias}.target_type = 'paper' \
                 AND {alias}.source_type = 'agent' AND {alias}.relationship = 'authored'"
            )
        };
        let sql = viewer.splice(
            &format!(
                "SELECT DISTINCT rp.source_id, e.source_id, {written_rp} \
                   FROM edges e \
                   JOIN edges rp \
                     ON rp.target_id = $1 AND rp.target_type = 'paper' \
                    AND rp.source_type = 'agent' \
                    AND (rp.relationship = 'authored' \
                         OR (rp.relationship = '{record}' \
                             AND EXISTS (SELECT 1 FROM edges ra \
                                          WHERE {authored_ra} \
                                            AND ra.source_id = rp.source_id \
                                            AND {in_force_ra} AND {marked_ra} \
                                            AND {same_ingest} \
                                            /* {{EDGE_VISIBILITY:ra}} */))) \
                    AND {in_force_rp} AND {marked_rp} \
                    AND rp.properties ->> '{replaces}' = e.source_id::text \
                    AND {written_rp} = ANY($4::text[]) \
                  WHERE {authored_e} \
                    AND NOT {in_force_e} AND e.valid_to > e.created_at \
                    AND e.source_id = ANY($3::uuid[]) \
                    AND {written_e} = $2::text \
                    AND NOT EXISTS (SELECT 1 FROM edges k \
                                     WHERE {authored_k} AND k.source_id = e.source_id \
                                       AND {written_k} = $2::text \
                                       AND ({in_force_k} OR k.valid_to > rp.created_at) \
                                       /* {{EDGE_VISIBILITY:k}} */) \
                    /* {{EDGE_VISIBILITY:e}} */ \
                    /* {{EDGE_VISIBILITY:rp}} */",
                written_rp = written("rp"),
                written_e = written("e"),
                written_k = written("k"),
                authored_ra = authored("ra"),
                in_force_ra = in_force("ra"),
                marked_ra = crate::repos::ingest_written::ingest_written_edge_sql("ra"),
                same_ingest = crate::repos::ingest_written::same_ingest_sql("ra", "rp"),
                record = crate::AUTHOR_REPLACEMENT_RELATIONSHIP,
                authored_e = authored("e"),
                authored_k = authored("k"),
                in_force_rp = in_force("rp"),
                in_force_e = in_force("e"),
                in_force_k = in_force("k"),
                marked_rp = crate::repos::ingest_written::ingest_written_edge_sql("rp"),
                replaces = AUTHORED_REPLACES_KEY,
            ),
            5,
        );
        let mut q = sqlx::query_as::<_, (Uuid, Uuid, Option<String>)>(&sql)
            .bind(paper_id)
            .bind(creator.to_string())
            .bind(recorded)
            .bind(writers.iter().map(Uuid::to_string).collect::<Vec<String>>());
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let mut out: Vec<AuthorReplacement> = q
            .fetch_all(&mut *conn)
            .await?
            .into_iter()
            .filter_map(|(replacing, replaced, by)| {
                Some(AuthorReplacement {
                    replacing,
                    replaced,
                    written_by: by?.parse().ok()?,
                })
            })
            .collect();
        out.sort_by_key(|r| (r.replaced, r.replacing, r.written_by));
        Ok(out)
    }

    /// Take `agent_id` off `paper_id` as an author: retract its in-force
    /// `authored` edge into the paper and its in-force `asserts` edges onto
    /// the claims THIS paper asserts, except a claim that another paper the
    /// agent still authors also asserts (that attribution is not this
    /// paper's to remove). Retraction, not deletion: the rows survive with
    /// `valid_to` closed, and the document walk's
    /// `create_if_absent_including_retracted` writes never revive them.
    ///
    /// What a document ingest does when an explicit `agent_id` replaces the
    /// name-derived node an earlier ingest of the same document attached
    /// (backlog 94cc12db). Agent-to-claim and agent-to-paper edges carry no
    /// factor and no BBA (`edges_auto_factor` and the DS auto-wire both
    /// require claim endpoints), so nothing derived is left behind.
    ///
    /// Returns `(authored, asserts)` retracted.
    ///
    /// # Errors
    /// `DbError::WriteRefused` (run it in a transaction and roll back: some
    /// edges may have closed) when an edge this session can read was not
    /// closed: the spliced writable predicate, and 117's owner-scoped UPDATE
    /// under it, skip a row the session may not write without an error, so
    /// the count tells. An agent's edges are `('public', world)` (migration
    /// 120), so on an application session that is the answer; a privileged
    /// (bypass) session retracts them.
    /// `DbError::QueryFailed` if the statement fails.
    pub async fn retract_author_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        paper_id: Uuid,
        agent_id: Uuid,
    ) -> Result<(u64, u64), DbError> {
        let in_force =
            |alias: &str| crate::repos::edge::EDGE_IN_FORCE.replace("e.", &format!("{alias}."));
        // 1. What the session can SEE of this author on this paper (read
        //    predicate). The write below is gated separately: one statement
        //    cannot carry both marker spellings.
        let read = viewer.splice(
            &format!(
                "SELECT e.id FROM edges e \
                  WHERE e.source_id = $1 AND e.source_type = 'agent' \
                    AND e.target_id = $2 AND e.target_type = 'paper' \
                    AND e.relationship = 'authored' AND {e} \
                    /* {{EDGE_VISIBILITY:e}} */ \
                 UNION ALL \
                 SELECT a.id FROM edges a \
                  WHERE a.source_id = $1 AND a.source_type = 'agent' \
                    AND a.target_type = 'claim' AND a.relationship = 'asserts' AND {a} \
                    /* {{EDGE_VISIBILITY:a}} */ \
                    AND EXISTS (SELECT 1 FROM edges pc \
                                 WHERE pc.source_id = $2 AND pc.source_type = 'paper' \
                                   AND pc.relationship = 'asserts' \
                                   AND pc.target_id = a.target_id \
                                   AND pc.target_type = 'claim' AND {pc}) \
                    AND NOT EXISTS ( \
                        SELECT 1 FROM edges oa \
                          JOIN edges oc ON oc.source_id = oa.target_id \
                                       AND oc.source_type = 'paper' \
                                       AND oc.relationship = 'asserts' \
                                       AND oc.target_id = a.target_id \
                                       AND oc.target_type = 'claim' AND {oc} \
                         WHERE oa.source_id = $1 AND oa.source_type = 'agent' \
                           AND oa.relationship = 'authored' AND oa.target_type = 'paper' \
                           AND oa.target_id <> $2 AND {oa})",
                e = in_force("e"),
                a = in_force("a"),
                pc = in_force("pc"),
                oc = in_force("oc"),
                oa = in_force("oa"),
            ),
            3,
        );
        let mut q = sqlx::query_scalar::<_, Uuid>(&read)
            .bind(agent_id)
            .bind(paper_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let seen: Vec<Uuid> = q.fetch_all(&mut *conn).await?;
        if seen.is_empty() {
            return Ok((0, 0));
        }
        // 2. Retract them, gated by the session's WRITABLE set (and row
        //    security under it).
        let write = viewer.splice_write(
            "UPDATE edges AS e SET valid_to = now() \
              WHERE e.id = ANY($1::uuid[]) /* {WRITABLE:e} */ \
             RETURNING e.relationship",
            2,
        );
        let mut q = sqlx::query_scalar::<_, String>(&write).bind(&seen);
        if let Some(w) = viewer.writable_bind() {
            q = q.bind(w);
        }
        let done: Vec<String> = q.fetch_all(&mut *conn).await?;
        if done.len() < seen.len() {
            return Err(DbError::WriteRefused {
                entity: "edge".to_string(),
                id: agent_id,
                action: "retract this author's edges on the paper".to_string(),
            });
        }
        let authored = done.iter().filter(|r| r.as_str() == "authored").count();
        Ok((
            u64::try_from(authored).unwrap_or(0),
            u64::try_from(done.len() - authored).unwrap_or(0),
        ))
    }
}

/// Property on an `authored` edge a document ingest wrote for an explicit
/// `source.authors[].agent_id` (backlog 94cc12db): `true`. Name-derived
/// author edges never carry it.
pub const AUTHORED_EXPLICIT_KEY: &str = "explicit_agent_id";
/// Property on an explicit `authored` edge: the author's name as the
/// extraction spelled it, so a later name-only ingest of the same document
/// finds the explicit author instead of attaching the name-derived node too.
pub const AUTHORED_NAME_KEY: &str = "author_name";
/// Property on an explicit `authored` edge naming an agent the ingester
/// neither is nor operates: `true` while the attribution is the ingester's
/// word alone, until the named person countersigns. Such an author gets no
/// `asserts` edge, and the agent card's `authored_papers` does not count it.
/// The same key the card reads
/// ([`crate::agent_lookup::AUTHORSHIP_PENDING_PROPERTY`]): one spelling.
pub const AUTHORED_PENDING_KEY: &str = crate::agent_lookup::AUTHORSHIP_PENDING_PROPERTY;
/// Property on a pending explicit `authored` edge: the agent that ingested
/// the document, which is the one asserting the authorship
/// ([`crate::agent_lookup::AUTHORSHIP_INGESTED_BY_PROPERTY`]).
pub const AUTHORED_INGESTED_BY_KEY: &str = crate::agent_lookup::AUTHORSHIP_INGESTED_BY_PROPERTY;
/// Property on the REPLACING author's `authored` edge, written by the operator
/// replacement only: the name-derived agent whose authorship of the paper
/// that ingest retracted and this author replaces, as a UUID string. The
/// walk writes it only when its retraction actually retracted an `authored`
/// edge, which only a maintenance connection can do (an application session
/// is refused before anything is written), and it is a reserved edge key
/// ([`crate::RESERVED_EDGE_PROPERTIES`]), so no generic writer sets it. When
/// the replacing agent already had an `authored` edge into the paper, the same
/// key sits on a separate [`crate::AUTHOR_REPLACEMENT_RELATIONSHIP`] edge
/// instead (a signed edge is never edited). It is the one signal
/// [`PaperRepository::retracted_author_ids_conn`] reads.
pub const AUTHORED_REPLACES_KEY: &str = "replaces_author";

/// The refusal for an application edge write whose `properties` carry
/// [`AUTHORED_REPLACES_KEY`].
pub const AUTHORED_REPLACES_KEY_RESERVED: &str =
    "properties.replaces_author is reserved for the operator's author replacement \
     (the document ingest on the maintenance connection); nothing was written";

/// One operator replacement of a recorded author
/// ([`PaperRepository::recorded_author_replacements_conn`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorReplacement {
    /// The agent whose in-force `authored` row names [`Self::replaced`].
    pub replacing: Uuid,
    /// The recorded author whose row the replacement retracted.
    pub replaced: Uuid,
    /// The principal whose ingest wrote the replacing row (its marker).
    pub written_by: Uuid,
}

/// One in-force `authored` edge into a paper
/// ([`PaperRepository::author_edges_conn`]).
#[derive(Debug, Clone)]
pub struct PaperAuthorEdge {
    pub edge_id: Uuid,
    pub agent_id: Uuid,
    /// `properties.position`, when it is a non-negative integer.
    pub position: Option<i64>,
    /// Written for an explicit `agent_id` ([`AUTHORED_EXPLICIT_KEY`]).
    pub explicit: bool,
    /// The extraction's spelling, on an explicit edge ([`AUTHORED_NAME_KEY`]).
    pub author_name: Option<String>,
    /// The authorship awaits the person's countersignature
    /// ([`AUTHORED_PENDING_KEY`]).
    pub pending: bool,
    /// On a pending edge, the ingester that asserted the authorship
    /// ([`AUTHORED_INGESTED_BY_KEY`]).
    pub ingested_by: Option<Uuid>,
    /// The principal whose document ingest wrote the edge, from its
    /// ingest-written marker (`crate::ingest_written_by_sql`); `None` for an
    /// edge the walk did not mark (written before the marker existed).
    pub written_by: Option<Uuid>,
    /// The canonical ORCID the ingest matched this author on, from its
    /// marker's author record (`crate::AuthorRecord`).
    pub orcid: Option<String>,
    /// On an ORCID-matched author, the spelling it was ingested under.
    pub orcid_spelling: Option<String>,
    /// The normalised name the ingest recorded for an author it knows by
    /// name only.
    pub recorded_name: Option<String>,
}

impl PaperAuthorEdge {
    /// Written by the ingest's name path: neither for an `agent_id` nor
    /// matched on an ORCID.
    #[must_use]
    pub fn by_name(&self) -> bool {
        !self.explicit && self.orcid.is_none()
    }
}

/// What [`PaperRepository::list_authors_bounded`] returns: per paper, its
/// listed authors (each with whether it was listed from a recorded row) and
/// whether more exist.
pub type BoundedAuthorListings =
    std::collections::HashMap<Uuid, (Vec<(PaperAuthorListing, bool)>, bool)>;

/// The columns [`PaperRepository::list_authors`] and
/// [`PaperRepository::list_authors_bounded`] read for one `authored` edge
/// `e` from agent `a`, in [`AuthorListingRow`] order. The author's name is
/// read through migration 309's `epigraph_human_named_to_viewer` on the
/// stamped session: an unnamed human author is listed under the
/// `oauth:<client row id>` placeholder a nameless service principal carries
/// (migration 322, operator ruling C7); its position, role and affiliations are the
/// ingester's edge data and shown as for any author.
///
/// An author matched on ORCID is one node for every spelling, so a named one
/// is listed under the spelling THIS paper's ingest recorded
/// ([`crate::AuthorRecord`]), not under the name its node carries.
fn author_listing_columns() -> String {
    format!(
        "a.id, CASE WHEN public.epigraph_human_named_to_viewer(a.id) \
                    THEN COALESCE(e.properties -> '{marker}' ->> '{spelling}', a.display_name) \
                    ELSE public.epigraph_unnamed_agent_name(a.id) END, \
         CASE WHEN e.properties ->> 'position' ~ '^[0-9]{{1,9}}$' \
              THEN (e.properties ->> 'position')::bigint END, \
         COALESCE(e.properties ->> 'role', 'author'), \
         CASE WHEN jsonb_typeof(e.properties -> 'affiliations') = 'array' \
              THEN e.properties -> 'affiliations' ELSE '[]'::jsonb END, \
         {pending}, \
         CASE WHEN {pending} THEN e.properties ->> '{ingested_by}' END, \
         {written_by}",
        marker = crate::repos::ingest_written::INGEST_WRITTEN_PROPERTY,
        spelling = crate::repos::ingest_written::AUTHOR_SPELLING_FIELD,
        pending = crate::agent_lookup::authorship_pending_sql("e"),
        ingested_by = AUTHORED_INGESTED_BY_KEY,
        written_by = crate::repos::ingest_written::ingest_written_by_sql("e"),
    )
}

/// The predicate both author listings read edge `e` under: an in-force,
/// ingest-written (`crate::ingest_written_edge_sql`) `agent -authored->
/// paper` edge (each listing adds the viewer's edge visibility marker in its
/// own statement).
fn authored_in_force_readable() -> String {
    format!(
        "e.target_type = 'paper' AND e.source_type = 'agent' AND e.relationship = 'authored' \
         AND {in_force} AND {marked}",
        in_force = crate::repos::edge::EDGE_IN_FORCE,
        marked = crate::repos::ingest_written::ingest_written_edge_sql("e"),
    )
}

/// An authorship edge `e`'s extraction position, when it is a non-negative
/// integer.
const AUTHOR_LISTING_POSITION: &str = "CASE WHEN e.properties ->> 'position' ~ '^[0-9]{1,9}$' \
     THEN (e.properties ->> 'position')::bigint END";

type AuthorListingRow = (
    Uuid,
    Option<String>,
    Option<i64>,
    String,
    serde_json::Value,
    bool,
    Option<String>,
    Option<String>,
);

fn author_listing(
    (agent_id, display_name, position, role, affiliations, pending, by, written): AuthorListingRow,
) -> PaperAuthorListing {
    PaperAuthorListing {
        agent_id,
        display_name,
        position,
        role,
        affiliations: affiliations
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default(),
        pending_countersign: pending,
        ingested_by: by.and_then(|s| s.parse().ok()),
        written_by: written.and_then(|s| s.parse().ok()),
    }
}

/// One author of a paper as [`PaperRepository::list_authors`] lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaperAuthorListing {
    pub agent_id: Uuid,
    /// This paper's own spelling for an author its ingest matched on ORCID,
    /// else the agent's name (both only where the reader may see it named).
    pub display_name: Option<String>,
    /// `properties.position` (the extraction's index), when it is a
    /// non-negative integer.
    pub position: Option<i64>,
    /// `properties.role`, `"author"` when absent.
    pub role: String,
    /// `properties.affiliations` (strings only).
    pub affiliations: Vec<String>,
    /// The authorship is an ingester's word, awaiting the person's
    /// countersignature ([`AUTHORED_PENDING_KEY`]): show it as pending,
    /// never as a plain author.
    pub pending_countersign: bool,
    /// On a pending authorship, the ingester that asserted it
    /// ([`AUTHORED_INGESTED_BY_KEY`]); `None` otherwise.
    pub ingested_by: Option<Uuid>,
    /// The principal whose document ingest wrote this authorship (its
    /// ingest-written marker, `crate::ingest_written_by_sql`). Every listed
    /// author has one: only ingest-written authorships are listed. A reader
    /// that combines a paper's authors with one ingest's record of a claim
    /// (`crate::ClaimIngestRepository`) keeps the authors whose `written_by`
    /// is that record's ingester.
    pub written_by: Option<Uuid>,
}

/// Minimal claim shape returned by [`PaperRepository::list_asserted_claims`].
#[derive(Debug, Clone)]
pub struct AssertedClaimRow {
    pub id: Uuid,
    pub content: String,
    pub truth_value: f64,
    pub agent_id: Uuid,
    pub content_hash: [u8; 32],
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// The row's real retirement state (`COALESCE(is_current, true)`); the
    /// query does not filter on it.
    pub is_current: bool,
    /// The claim this one superseded, if any.
    pub supersedes: Option<Uuid>,
}

/// One ingest principal of a paper ([`PaperRepository::ingest_principals`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaperIngestPrincipal {
    /// The principal whose document ingest wrote the edges (the
    /// ingest-written marker's `by`).
    pub ingested_by: Uuid,
    /// Its oldest readable in-force ingest-written edge on the paper.
    pub first_written_at: chrono::DateTime<chrono::Utc>,
}

/// One claim of one ingest principal's listing of a paper
/// ([`PaperRepository::list_asserted_claims_by`]).
#[derive(Debug, Clone)]
pub struct IngestAssertedClaimRow {
    pub claim: AssertedClaimRow,
    /// THAT ingest created the claim (its own creation record, naming the
    /// claim's filer); `false`: it found the claim already there.
    pub created_claim: bool,
}

// =============================================================================
// THE PAPER DOCUMENT KEY (backlog 90756d26)
// =============================================================================
//
// `papers.doi` is the document identity key. Every writer and every reader of
// it, on every transport, goes through the functions below (the key, its
// spellings, and the lookup predicate over them): the MCP
// ingestion and paper-query tools (`epigraph-mcp` `tools/ingestion.rs`) and the
// REST paper routes (`epigraph-api` `routes/papers.rs`). Before they were
// shared, the REST routes stored and matched the caller's spelling verbatim, so
// `https://doi.org/10.x/y`, `doi:10.x/y` and `10.x/y` were three keys there and
// one key over MCP.
//
// Pure functions (the SQL ones only build a statement fragment; none touches
// the database): they live here because this module owns the column they key,
// and both transports already depend on this crate.
//
// Two forms of one key, built on one prefix list ([`DOI_KEY_PREFIXES`]) and one
// bare-DOI test ([`is_bare_doi`]):
//
// - [`canonical_document_key`], the STORED spelling. It keeps the caller's
//   case: existing `papers.doi` rows and their `doi:<key>` labels carry it, and
//   folding it would re-key them.
// - [`document_identity_key`], the case-folded IDENTITY, for deciding whether
//   two spellings name one document: the belief engine's same-source key
//   (`epigraph-engine` `source_dependence.rs`) and its edge-factor paper join
//   (`edge_factor::edge_source_is_intra`) compare with it (backlog e34fd66e).
//   Nothing stores it, so no row or label is re-keyed by it.

/// Resolver prefixes a caller may put in front of a DOI. Matched
/// case-insensitively; `doi:` also tolerates whitespace before the DOI.
pub const DOI_KEY_PREFIXES: [&str; 10] = [
    "https://doi.org/",
    "http://doi.org/",
    "https://dx.doi.org/",
    "http://dx.doi.org/",
    "https://www.doi.org/",
    "http://www.doi.org/",
    // Scheme-less resolver spellings: the key class this normalizer owns is
    // `^(https?://)?(dx\.|www\.)?doi\.org/`, with the scheme optional.
    "doi.org/",
    "dx.doi.org/",
    "www.doi.org/",
    "doi:",
];

/// True for a bare DOI: `10.` + a 4-9 digit registrant + `/` + a non-empty
/// suffix.
#[must_use]
pub fn is_bare_doi(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("10.") else {
        return false;
    };
    let Some((registrant, suffix)) = rest.split_once('/') else {
        return false;
    };
    (4..=9).contains(&registrant.len())
        && registrant.bytes().all(|b| b.is_ascii_digit())
        && !suffix.trim().is_empty()
}

/// The canonical spelling of a document identity key: trimmed, with a DOI
/// resolver prefix (`https://doi.org/`, `dx.doi.org`, `doi:`, ...) removed
/// when what follows is a bare DOI. A publisher's page that names the DOI in
/// its path (`https://<host>/doi/pdf/10.x/y`, see [`publisher_path_doi`]) is
/// that DOI too. Of a link, the query, the fragment and a trailing `/` are no
/// part of the DOI, and its `%2F` is a `/`. Anything else is returned trimmed and otherwise
/// unchanged. This is the spelling every writer stores.
///
/// An arXiv identifier (an `arxiv.org` abs or pdf link, `arXiv:<id>`, or a
/// bare `<id>`, see [`arxiv_id`]) is the arXiv DOI `10.48550/arXiv.<id>`,
/// its version dropped: the spelling the MCP ingest's `source.uri` branch
/// already stores, so a document given by its arXiv link in `source.doi` (or
/// to the REST paper route) converges on the row its arXiv uri made, rather
/// than being keyed twice (backlog 82ae05b3).
///
/// NOT lowercased: DOIs are case-insensitive, but existing rows and their
/// `doi:<key>` labels carry the caller's case, and folding it would re-key
/// them.
#[must_use]
pub fn canonical_document_key(raw: &str) -> String {
    let t = raw.trim();
    if let Some(id) = arxiv_id(t) {
        return format!("{ARXIV_DOI_PREFIX}{id}");
    }
    if is_link(t) {
        let link = link_tail_stripped(t);
        let decoded = slashes_decoded(link);
        if decoded != link {
            // The same link with its `/` written out; there is none to decode
            // the second time. A link that names no DOI stays as given.
            let key = canonical_document_key(&decoded);
            return if is_bare_doi(&key) {
                key
            } else {
                t.to_string()
            };
        }
        let key = doi_prefix_stripped(link);
        if is_bare_doi(&key) {
            return key;
        }
        if let Some(doi) = publisher_path_doi(link) {
            return doi.to_string();
        }
    }
    doi_prefix_stripped(t)
}

/// `link` with each percent-encoded `/` (`%2F`) written out. A `%2F` that
/// belongs to a DOI is `%252F` in a link, which holds none.
fn slashes_decoded(link: &str) -> String {
    link.replace("%2F", "/").replace("%2f", "/")
}

/// Whether `t` is a link: a URL, or a scheme-less DOI resolver address. Not
/// `doi:<doi>` or a bare DOI, whose suffix may hold any character.
fn is_link(t: &str) -> bool {
    let starts = |p: &str| {
        t.get(..p.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(p))
    };
    starts("https://")
        || starts("http://")
        || DOI_KEY_PREFIXES
            .iter()
            .any(|p| p.ends_with('/') && starts(p))
}

/// `t` without its `?query`, `#fragment` and trailing `/`. A `#` with nothing
/// behind it is kept: an old publisher DOI may end in one.
fn link_tail_stripped(t: &str) -> &str {
    let t = match t.find(['?', '#']) {
        Some(at) if at + 1 < t.len() => &t[..at],
        _ => t.strip_suffix('?').unwrap_or(t),
    };
    t.trim_end_matches('/')
}

/// The DOI in the path of a publisher's page: `/doi/<doi>`, with at most one
/// segment between that names a view of the same article (`/doi/pdf/<doi>`),
/// or with `/full` behind it. A supplement (`/doi/suppl/<doi>`) is a document
/// of its own, not the article: it keeps its own key.
fn publisher_path_doi(link: &str) -> Option<&str> {
    const VIEWS: [&str; 9] = [
        "abs",
        "abstract",
        "epdf",
        "epub",
        "full",
        "pdf",
        "pdfdirect",
        "pdfplus",
        "reader",
    ];
    // ASCII case folding keeps every byte offset.
    let at = link.to_ascii_lowercase().find("/doi/")?;
    let path = &link[at + "/doi/".len()..];
    let doi = match path.split_once('/') {
        Some((view, rest)) if VIEWS.iter().any(|v| v.eq_ignore_ascii_case(view)) => rest,
        _ => path,
    };
    let doi = match doi.rsplit_once('/') {
        Some((article, view)) if view.eq_ignore_ascii_case("full") && is_bare_doi(article) => {
            article
        }
        _ => doi,
    };
    is_bare_doi(doi).then_some(doi)
}

/// `t` trimmed, with one [`DOI_KEY_PREFIXES`] entry (case-insensitively)
/// removed when what follows is a bare DOI; anything else trimmed and
/// otherwise unchanged. The key every writer stored before arXiv keys were
/// canonicalized, and [`canonical_document_key`] for every key that is not
/// an arXiv identifier.
fn doi_prefix_stripped(t: &str) -> String {
    let t = t.trim();
    for prefix in DOI_KEY_PREFIXES {
        let Some(head) = t.get(..prefix.len()) else {
            continue;
        };
        if head.eq_ignore_ascii_case(prefix) {
            let rest = t[prefix.len()..].trim_start();
            if is_bare_doi(rest) {
                return rest.to_string();
            }
        }
    }
    t.to_string()
}

/// The DOI prefix arXiv registers its papers under (DataCite), as the ingest
/// spells it: `10.48550/arXiv.<id>`.
pub const ARXIV_DOI_PREFIX: &str = "10.48550/arXiv.";

/// The arXiv id (`YYMM.NNNN` or `YYMM.NNNNN`, or the old style
/// `hep-th/9901001`; version dropped) that `t`, as a WHOLE, names: an
/// `arxiv.org` abs or pdf link (scheme, `www.` / `export.`, a `vN` version, a
/// `.pdf` suffix optional), `arXiv:<id>`, a bare `<id>`, each with an optional
/// `vN`, or the arXiv DOI itself under any [`DOI_KEY_PREFIXES`] spelling. A
/// query, a fragment and a trailing `/` behind any of them are dropped: no id
/// holds one. Anchored, never a substring scan: a date-shaped digit run inside
/// another key is not an arXiv id.
fn arxiv_id(t: &str) -> Option<String> {
    let t = link_tail_stripped(t.trim());
    let lower = t.to_ascii_lowercase();
    // The arXiv DOI, bare or behind a resolver prefix.
    let doi = strip_document_key_prefix(&lower)
        .map(str::trim_start)
        .unwrap_or(&lower);
    if let Some(rest) = doi.strip_prefix("10.48550/arxiv.") {
        return versioned_arxiv_id(rest, false);
    }
    if let Some(rest) = lower.strip_prefix("arxiv:") {
        return versioned_arxiv_id(rest.trim_start(), false);
    }
    let link = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or(&lower);
    let link = link
        .strip_prefix("www.")
        .or_else(|| link.strip_prefix("export."))
        .unwrap_or(link);
    if let Some(path) = link.strip_prefix("arxiv.org/") {
        if let Some(id) = path.strip_prefix("abs/") {
            return versioned_arxiv_id(id, false);
        }
        if let Some(id) = path.strip_prefix("pdf/") {
            return versioned_arxiv_id(id, true);
        }
        return None;
    }
    versioned_arxiv_id(&lower, false)
}

/// The archives of the old-style arXiv ids (`<archive>/YYMMNNN`, up to March
/// 2007). Named, so that no other `word/1234567` is read as an arXiv id.
const OLD_ARXIV_ARCHIVES: [&str; 34] = [
    "acc-phys", "adap-org", "alg-geom", "ao-sci", "astro-ph", "atom-ph", "bayes-an", "chao-dyn",
    "chem-ph", "cmp-lg", "comp-gas", "cond-mat", "cs", "dg-ga", "funct-an", "gr-qc", "hep-ex",
    "hep-lat", "hep-ph", "hep-th", "math", "math-ph", "mtrl-th", "nlin", "nucl-ex", "nucl-th",
    "patt-sol", "physics", "plasm-ph", "q-alg", "q-bio", "quant-ph", "solv-int", "supr-con",
];

/// `s` (lower case) is exactly an arXiv id, then an optional `vN` (and, for a
/// pdf link, an optional `.pdf`): the id without its version. New style
/// `YYMM.NNNN[N]`, old style `<archive>[.<subject class>]/YYMMNNN`, the
/// subject class dropped as arXiv's own DOI does; `MM` is a month, 01-12.
fn versioned_arxiv_id(s: &str, pdf: bool) -> Option<String> {
    let s = if pdf {
        s.strip_suffix(".pdf").unwrap_or(s)
    } else {
        s
    };
    if let Some((archive, number)) = s.split_once('/') {
        let name = archive.split_once('.').map_or(archive, |(name, _)| name);
        let b = number.as_bytes();
        if !OLD_ARXIV_ARCHIVES.contains(&name)
            || b.len() < 7
            || !b[..7].iter().all(u8::is_ascii_digit)
            || !names_a_month(b)
            || !is_version_or_empty(&number[7..])
        {
            return None;
        }
        return Some(format!("{name}/{}", &number[..7]));
    }
    let b = s.as_bytes();
    if b.len() < 9 || !b[..4].iter().all(u8::is_ascii_digit) || b[4] != b'.' {
        return None;
    }
    // YYMM: the month half is 01..=12, so a date-shaped `YYYY.MMDD` run is
    // not an arXiv id.
    if !names_a_month(b) {
        return None;
    }
    let seq = b[5..].iter().take_while(|c| c.is_ascii_digit()).count();
    if !(4..=5).contains(&seq) {
        return None;
    }
    let end = 5 + seq;
    is_version_or_empty(&s[end..]).then(|| s[..end].to_string())
}

/// Whether the third and fourth of the leading digits of `b` (`YYMM`) are a
/// month, 01-12.
fn names_a_month(b: &[u8]) -> bool {
    (1..=12).contains(&((b[2] - b'0') * 10 + (b[3] - b'0')))
}

/// Nothing, or `vN`.
fn is_version_or_empty(s: &str) -> bool {
    s.is_empty()
        || s.strip_prefix('v')
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
}

/// The first new-style arXiv id inside `s`, as `YYMM.NNNN[N]`: a whole digit
/// run on both sides of the dot, its month 01-12. For a key that names arXiv
/// but is no spelling [`canonical_document_key`] knows
/// (`https://<host>/arXiv:<id>`); a caller must check that it does.
#[must_use]
pub fn arxiv_id_within(s: &str) -> Option<String> {
    let b = s.as_bytes();
    b.iter().enumerate().find_map(|(dot, c)| {
        if *c != b'.' {
            return None;
        }
        let head = b[..dot].iter().rev().take_while(|c| c.is_ascii_digit());
        let tail = b[dot + 1..].iter().take_while(|c| c.is_ascii_digit());
        let end = dot + 1 + tail.count();
        (head.count() == 4)
            .then(|| versioned_arxiv_id(&s[dot - 4..end], false))
            .flatten()
    })
}

/// The raw arXiv spellings an older writer may have stored for the arXiv id
/// `id` (before backlog 82ae05b3 such a key was stored as given), for an
/// exact-match lookup only: the abs and pdf links, `arXiv:<id>` and the bare
/// id, each without a version.
fn legacy_arxiv_spellings(id: &str) -> [String; 9] {
    [
        format!("https://arxiv.org/abs/{id}"),
        format!("http://arxiv.org/abs/{id}"),
        format!("arxiv.org/abs/{id}"),
        format!("https://arxiv.org/pdf/{id}"),
        format!("https://arxiv.org/pdf/{id}.pdf"),
        format!("http://arxiv.org/pdf/{id}"),
        format!("arXiv:{id}"),
        format!("arxiv:{id}"),
        id.to_string(),
    ]
}

/// Every stored spelling a lookup for `raw` must match, most preferred first:
/// the [`canonical_document_key`], then the key as given (trimmed), then, for
/// a bare DOI, each [`DOI_KEY_PREFIXES`] spelling of it and the DOI with a
/// trailing `/`, and, for an arXiv
/// DOI, every key a writer stored for it before arXiv keys were canonicalized
/// (backlog 82ae05b3), so such a row stays findable until it is merged
/// (`epigraph-operator merge-papers`): the key as given with only its
/// resolver prefix removed (the arXiv DOI in the caller's letter case), the
/// arXiv DOI spelled `ARXIV.` and `arxiv.`, bare and behind each
/// [`DOI_KEY_PREFIXES`] spelling, and each raw arXiv spelling of its id (an
/// abs or pdf link, `arXiv:<id>`, the bare id). Distinct, in that order.
///
/// The arXiv DOI's letter-case variants are listed because the case-variant
/// arm ([`document_key_rows_sql`]) folds only the resolver PREFIX: it needs
/// the stored key to end in the canonical key byte for byte, and
/// `10.48550/ARXIV.<id>` does not end in `10.48550/arXiv.<id>`.
///
/// The legacy spellings are what make a row written under a resolver URL
/// before keys were canonicalized findable by the bare DOI. On their own
/// they are exact-match; a lookup reaches a row keyed on a case variant of a
/// prefix (`HTTPS://DOI.ORG/...`) only through [`document_key_rows_sql`]
/// (lookups) or [`document_key_match_sql`] (a per-row filter).
///
/// A key that is not a bare DOI yields exactly one spelling, itself; a bare
/// DOI yields more than one. [`document_key_rows_sql`] relies on that.
#[must_use]
pub fn document_key_spellings(raw: &str) -> Vec<String> {
    let canonical = canonical_document_key(raw);
    let as_given = raw.trim().to_string();
    let bare = is_bare_doi(&canonical);
    let mut out = vec![canonical.clone()];
    if as_given != canonical {
        out.push(as_given);
    }
    if bare {
        for prefix in DOI_KEY_PREFIXES {
            let legacy = format!("{prefix}{canonical}");
            if !out.contains(&legacy) {
                out.push(legacy);
            }
        }
        // A link's trailing `/` was once kept in the stored key.
        let slashed = format!("{canonical}/");
        if !out.contains(&slashed) {
            out.push(slashed);
        }
        if let Some(id) = arxiv_id(&canonical) {
            let mut legacy = vec![doi_prefix_stripped(raw)];
            for doi in [
                format!("10.48550/ARXIV.{id}"),
                format!("10.48550/arxiv.{id}"),
            ] {
                legacy.extend(DOI_KEY_PREFIXES.iter().map(|p| format!("{p}{doi}")));
                legacy.push(doi);
            }
            legacy.extend(legacy_arxiv_spellings(&id));
            for l in legacy {
                if !out.contains(&l) {
                    out.push(l);
                }
            }
        }
    }
    out
}

/// Strip one [`DOI_KEY_PREFIXES`] entry (case-insensitively), if `t` starts
/// with one.
fn strip_document_key_prefix(t: &str) -> Option<&str> {
    DOI_KEY_PREFIXES.iter().find_map(|p| {
        t.get(..p.len())
            .filter(|head| head.eq_ignore_ascii_case(p))
            .map(|_| &t[p.len()..])
    })
}

/// A DOI resolver root with nothing behind it (`https://doi.org`,
/// `dx.doi.org/`, ...).
fn is_doi_resolver_root(t: &str) -> bool {
    let t = t.trim().trim_end_matches('/');
    DOI_KEY_PREFIXES
        .iter()
        .filter(|p| p.ends_with('/'))
        .any(|p| t.eq_ignore_ascii_case(p.trim_end_matches('/')))
}

/// What is behind the DOI prefixes of `t` ([`DOI_KEY_PREFIXES`]), all of them
/// peeled (`doi:https://doi.org/10.x` names `10.x`), trimmed; `""` for a
/// resolver root with nothing behind it. `None` when `t` carries no DOI
/// prefix. Unlike [`canonical_document_key`], this peels whatever follows the
/// prefix, not only a bare DOI: `doi:<uri>` (the label ingest builds for a
/// document identified by its URI) names that URI.
#[must_use]
pub fn peel_document_key_prefixes(t: &str) -> Option<&str> {
    let mut rest = match strip_document_key_prefix(t.trim()) {
        Some(r) => r,
        None if is_doi_resolver_root(t) => "",
        None => return None,
    };
    loop {
        rest = rest.trim();
        if is_doi_resolver_root(rest) {
            return Some("");
        }
        match strip_document_key_prefix(rest) {
            Some(r) => rest = r,
            None => return Some(rest),
        }
    }
}

/// The case-folded identity of a document key, for deciding whether two
/// spellings name ONE document (see the section comment): every
/// [`DOI_KEY_PREFIXES`] spelling peeled ([`peel_document_key_prefixes`]),
/// trimmed, trailing `/` removed, ASCII-lowercased (DOIs are
/// case-insensitive). `None` for a blank result, a placeholder
/// (`epigraph_core::domain::evidence::is_placeholder_id`: "unknown", "n/a",
/// ...; an identity built on one would merge every DOI-less document) or
/// anything that is still a URL once the prefixes are gone (a web page is not
/// a DOI). Percent-encoded DOIs are not decoded, so one DOI written both ways
/// stays two identities.
///
/// Every other DOI-resolver spelling [`canonical_document_key`] folds together
/// has one identity here, so two such values the stored key treats as one
/// document are never two sources to the belief engine. The arXiv spellings
/// it folds onto the arXiv DOI (an abs or pdf link, `arXiv:<id>`, a bare id;
/// backlog 82ae05b3) are NOT folded here yet: an arXiv link is still a web
/// URL to the engine, and `arXiv:<id>` its own identity, as before.
#[must_use]
pub fn document_identity_key(raw: &str) -> Option<String> {
    let t = peeled_document_key(raw);
    if t.contains("://") || epigraph_core::domain::evidence::is_placeholder_id(t) {
        None
    } else {
        Some(t.to_ascii_lowercase())
    }
}

/// `raw` with every [`DOI_KEY_PREFIXES`] spelling peeled
/// ([`peel_document_key_prefixes`]), trimmed, trailing `/` removed: the part
/// of a document key that names the document. Shared by
/// [`document_identity_key`] and [`is_placeholder_document_key`], so what the
/// belief engine treats as no identity and what a writer refuses cannot drift.
fn peeled_document_key(raw: &str) -> &str {
    let t = raw.trim();
    peel_document_key_prefixes(t)
        .unwrap_or(t)
        .trim()
        .trim_end_matches('/')
}

/// True when the document key `raw` means "this document has no identifier":
/// once its DOI resolver prefixes and trailing `/` are peeled
/// ([`peeled_document_key`]), it is blank or a placeholder
/// (`epigraph_core::domain::evidence::is_placeholder_id`: "unknown", "n/a",
/// ...). So `doi:unknown`, `https://doi.org/unknown`, `unknown/` and a bare
/// resolver root (`https://doi.org/`) are placeholders, as `unknown` is
/// (backlog cc71759f): keyed on one, every DOI-less document posted with it
/// collapsed onto one paper row.
///
/// The test both transports' writers apply to a document key: the REST paper
/// route refuses one, and the MCP ingest tools treat one as absent. Unlike
/// [`document_identity_key`], a URL that is not a DOI resolver link
/// (`https://example.org/report`) is NOT a placeholder: it is a usable key.
#[must_use]
pub fn is_placeholder_document_key(raw: &str) -> bool {
    epigraph_core::domain::evidence::is_placeholder_id(peeled_document_key(raw))
}

/// The case-variant arm shared by [`document_key_match_sql`] and
/// [`document_key_rows_sql`]: `column` equals one of the spellings bound at
/// `$bind` ignoring letter case AND ends in the canonical key (`$bind[1]`)
/// exactly, so only the resolver PREFIX is folded.
///
/// `fold` is the case fold, applied to both sides: [`DOCUMENT_KEY_FOLD`] in a
/// lookup over `papers`, whose index on it is what serves the arm; plain
/// `lower` in a per-row filter, which needs no index and so does not pay a
/// non-inlined function call per row. Both fold identically.
fn case_variant_arm_sql(column: &str, bind: usize, fold: &str) -> String {
    format!(
        "({fold}({column}) = ANY(SELECT {fold}(s) FROM unnest(${bind}::text[]) AS s) \
         AND right({column}, char_length((${bind}::text[])[1])) = (${bind}::text[])[1])"
    )
}

/// The case fold of a document key that `papers_doi_fold_idx` indexes
/// (migration 351): `pg_catalog.lower`, wrapped in a LEAKPROOF, non-inlinable
/// SQL function. `papers` is FORCE RLS (246), and under row security a qual
/// that is not leakproof is evaluated only after the policy, so it can be no
/// index condition; `lower` itself is not marked leakproof, so an index on
/// `lower(doi)` would never serve the application's lookup (backlog
/// cc71759f).
pub const DOCUMENT_KEY_FOLD: &str = "public.epigraph_document_key_fold";

/// The per-row SQL predicate for a `papers.doi` match: true when `column`
/// holds a stored spelling of the document key whose
/// [`document_key_spellings`] are bound at `$bind` (as `text[]`).
///
/// A row matches when its key is one of the spellings exactly, OR when it
/// equals one of them ignoring letter case AND ends in the canonical key
/// (`$bind[1]`) exactly. The second arm is what finds a legacy row keyed on a
/// case variant of a resolver prefix (`HTTPS://DOI.ORG/10.x/y`, `Doi:10.x/y`;
/// backlog f3a3ca54), which [`canonical_document_key`] already folds onto the
/// bare DOI but a byte-for-byte match missed, so a re-ingest twinned it. Only
/// the PREFIX is compared case-insensitively: the suffix is the canonical key
/// itself, so its case is kept (keys are not lowercased; see
/// [`canonical_document_key`]). For a key that is not a bare DOI the spellings
/// are just the key, and the second arm then admits nothing but that key.
///
/// **Only for a filter applied to rows already reached another way** (the
/// recall paper filter joins `papers` by primary key). The second arm folds
/// with plain `lower`, which no index serves, and an OR of the two arms is
/// no index probe anyway, so as the WHERE of a lookup over `papers` it makes
/// even an exact hit scan the whole table; a lookup uses
/// [`document_key_rows_sql`].
///
/// `column` must be a trusted identifier (a static literal such as `doi` or
/// `p.doi`), never caller input.
#[must_use]
pub fn document_key_match_sql(column: &str, bind: usize) -> String {
    format!(
        "({column} = ANY(${bind}::text[]) OR {variant})",
        variant = case_variant_arm_sql(column, bind, "lower"),
    )
}

/// A `SELECT {columns} FROM papers` returning the rows a lookup for the
/// document key whose [`document_key_spellings`] are bound at `$bind` (as
/// `text[]`) finds: every row stored under one of the spellings EXACTLY; or,
/// only when there is none, every legacy row keyed on a case variant of a
/// resolver prefix (the arm [`document_key_match_sql`] describes; backlog
/// f3a3ca54).
///
/// The fallback is what keeps the lookup on the unique index. The exact set
/// is an index probe. The case-variant set is gated by an uncorrelated `NOT
/// EXISTS` over the exact spellings (planned once, as a one-time filter), so
/// on a hit it never runs; it also never runs for a key that is not a bare
/// DOI, whose spellings are the key alone (`cardinality = 1`) and which
/// therefore has no prefix to fold. On a miss on a bare DOI (a new paper's
/// first ingest) it is an index probe too: it folds with
/// [`DOCUMENT_KEY_FOLD`], which `papers_doi_fold_idx` (migration 351) indexes
/// and which, being LEAKPROOF, is an index condition under `papers`' row
/// security (backlog cc71759f).
///
/// Wrap it as a derived table and rank by
/// `array_position($bind::text[], doi)` (canonical first; a case-variant row
/// ranks NULL, last), with `doi` as the tiebreak: see
/// [`document_key_first_sql`]. `columns` must be plain `papers` column names
/// written by the caller, never caller input, and must include `doi` to rank.
#[must_use]
pub fn document_key_rows_sql(columns: &str, bind: usize) -> String {
    document_key_rows_in_sql(columns, bind, "TRUE")
}

/// [`document_key_rows_sql`] restricted to the rows `scope` admits (migration
/// 246: a `papers` row carries the tenancy of the ingest that wrote it).
/// `scope` is applied to BOTH arms and to the exact-spelling gate, so a row
/// outside the scope neither matches nor suppresses the case-variant fallback
/// for a row inside it.
///
/// `scope` must be a trusted SQL predicate (a static literal, binds as
/// `$n` placeholders, never caller input) over UNQUALIFIED `papers` columns:
/// inside the gate's `papers k` an unqualified name resolves to `k`, in the
/// arms to their own `papers`.
#[must_use]
pub fn document_key_rows_in_sql(columns: &str, bind: usize, scope: &str) -> String {
    format!(
        "SELECT {columns} FROM papers WHERE doi = ANY(${bind}::text[]) AND ({scope}) \
         UNION ALL \
         SELECT {columns} FROM papers \
         WHERE cardinality(${bind}::text[]) > 1 \
           AND NOT EXISTS (SELECT 1 FROM papers k \
                            WHERE k.doi = ANY(${bind}::text[]) AND ({scope})) \
           AND {variant} AND ({scope})",
        variant = case_variant_arm_sql("doi", bind, DOCUMENT_KEY_FOLD),
    )
}

/// The single best row of [`document_key_rows_sql`]: `SELECT {columns}`
/// (plain `papers` column names written by the caller, never caller input)
/// of the exact spelling earliest in the list, canonical first, else of a
/// case-variant row, ties broken by `doi`. Used by every `papers` lookup that
/// resolves a key to one paper.
#[must_use]
pub fn document_key_first_sql(columns: &str, bind: usize) -> String {
    document_key_first_in_sql(columns, bind, "TRUE")
}

/// [`document_key_first_sql`] over [`document_key_rows_in_sql`]: the single
/// best row of the document key among the rows `scope` admits (the same
/// trusted-literal rule for `scope`).
#[must_use]
pub fn document_key_first_in_sql(columns: &str, bind: usize, scope: &str) -> String {
    format!(
        "SELECT {columns} FROM ({rows}) AS m \
         ORDER BY array_position(${bind}::text[], m.doi), m.doi LIMIT 1",
        rows = document_key_rows_in_sql("*", bind, scope),
    )
}

#[cfg(test)]
mod document_key_tests {
    use super::*;

    const BARE: &str = "10.1021/acsnano.9b05650";

    #[test]
    fn a_doi_in_any_letter_case_has_one_set_of_folded_spellings() {
        for (a, b) in [
            (BARE, "HTTPS://DOI.ORG/10.1021/ACSNANO.9B05650"),
            ("10.6/AbC", "doi:10.6/aBc"),
            ("10.1000.10/X", "10.1000.10/x"),
            ("arXiv:2401.00001v2", "10.48550/ARXIV.2401.00001"),
        ] {
            let of = |raw: &str| {
                folded_doi_spellings(raw)
                    .into_iter()
                    .collect::<std::collections::BTreeSet<_>>()
            };
            assert!(!of(a).is_disjoint(&of(b)), "{a:?} and {b:?}");
            assert!(of(a).iter().all(|s| *s == s.to_ascii_lowercase()));
        }
        for raw in ["urn:doc:AbC", "10.x/AbC", "10./a", "10.6/", "10.6", ""] {
            assert!(folded_doi_spellings(raw).is_empty(), "{raw:?}");
        }
    }

    /// `document_key_rows_sql` skips its case-variant scan when the
    /// spellings array has one element, on the strength of this: a key that
    /// is not a bare DOI has no resolver prefix to fold and yields one
    /// spelling, and a bare DOI, however it is spelled, yields more.
    #[test]
    fn only_a_bare_doi_has_more_than_one_spelling() {
        for raw in [
            BARE,
            "  10.1021/acsnano.9b05650 ",
            "HTTPS://DOI.ORG/10.1021/acsnano.9b05650",
            "doi: 10.1021/acsnano.9b05650",
            // An arXiv id is the arXiv DOI (backlog 82ae05b3).
            "arxiv:2401.00001",
        ] {
            assert!(document_key_spellings(raw).len() > 1, "{raw:?}");
        }
        for raw in [
            "urn:epigraph:doc:abc",
            "  URN:EPIGRAPH:DOC:abc  ",
            "https://doi.org/not-a-doi",
            "DOI:not-a-doi",
        ] {
            assert_eq!(document_key_spellings(raw).len(), 1, "{raw:?}");
        }
    }

    #[test]
    fn every_resolver_spelling_canonicalizes_to_the_bare_doi() {
        for raw in [
            "https://doi.org/10.1021/acsnano.9b05650",
            "http://dx.doi.org/10.1021/acsnano.9b05650",
            "HTTPS://WWW.DOI.ORG/10.1021/acsnano.9b05650",
            "doi:10.1021/acsnano.9b05650",
            "doi: 10.1021/acsnano.9b05650",
            "  10.1021/acsnano.9b05650  ",
            // Scheme-less resolver spellings (the reconcile count's regex
            // makes the scheme optional, so the normalizer must too).
            "doi.org/10.1021/acsnano.9b05650",
            "dx.doi.org/10.1021/acsnano.9b05650",
            "WWW.DOI.ORG/10.1021/acsnano.9b05650",
        ] {
            assert_eq!(canonical_document_key(raw), BARE, "{raw:?}");
        }
    }

    #[test]
    fn non_doi_keys_are_kept_verbatim_but_trimmed() {
        for raw in [
            "https://doi.org/about",
            "https://doi.org/10.1021",
            "https://doi.org/10.12/short-registrant",
            "https://example.org/paper.pdf",
            "urn:epigraph:doc:some-title-abc",
        ] {
            assert_eq!(canonical_document_key(&format!(" {raw} ")), raw);
        }
    }

    #[test]
    fn spellings_put_the_canonical_key_first_and_cover_every_legacy_prefix() {
        let s = document_key_spellings("https://doi.org/10.1021/acsnano.9b05650");
        assert_eq!(s[0], BARE);
        for prefix in DOI_KEY_PREFIXES {
            let legacy = format!("{prefix}{BARE}");
            assert_eq!(
                s.iter().filter(|x| **x == legacy).count(),
                1,
                "{legacy} exactly once in {s:?}"
            );
        }
        assert!(s.contains(&format!("{BARE}/")), "{s:?}");
        assert_eq!(s.len(), 2 + DOI_KEY_PREFIXES.len(), "{s:?}");
        // Named, not only through the array: a lookup by the bare DOI must
        // reach a row an older writer stored scheme-less.
        for legacy in ["doi.org/", "dx.doi.org/", "www.doi.org/"] {
            assert!(s.contains(&format!("{legacy}{BARE}")), "{legacy} in {s:?}");
        }
    }

    #[test]
    fn a_case_variant_prefix_is_matched_as_given_too() {
        let raw = "HTTPS://DOI.ORG/10.1021/acsnano.9b05650";
        let s = document_key_spellings(raw);
        assert_eq!(s[0], BARE);
        assert_eq!(s[1], raw);
    }

    /// Backlog e34fd66e: one document, one identity, for every spelling the
    /// stored key folds together (the scheme-less resolver spellings
    /// included) and for case variants, which the stored key keeps apart.
    #[test]
    fn every_spelling_of_one_document_has_one_identity() {
        let spellings = [
            "10.1021/acsnano.9b05650",
            "10.1021/ACSNANO.9B05650",
            "https://doi.org/10.1021/acsnano.9b05650",
            "HTTPS://WWW.DOI.ORG/10.1021/acsnano.9b05650/",
            "http://dx.doi.org/10.1021/acsnano.9b05650",
            "doi:10.1021/acsnano.9b05650",
            " DOI: 10.1021/acsnano.9b05650 ",
            "doi.org/10.1021/acsnano.9b05650",
            "dx.doi.org/10.1021/acsnano.9b05650",
            "WWW.DOI.ORG/10.1021/acsnano.9b05650",
            "doi:https://doi.org/10.1021/acsnano.9b05650",
        ];
        for raw in spellings {
            assert_eq!(document_identity_key(raw).as_deref(), Some(BARE), "{raw:?}");
            // The identity is the stored key, case-folded.
            assert_eq!(
                document_identity_key(&canonical_document_key(raw)).as_deref(),
                Some(BARE),
                "{raw:?}"
            );
        }
        // A document identified by its URI: the `doi:<uri>` label names it.
        assert_eq!(
            document_identity_key("doi:urn:epigraph:doc:Some-Title"),
            document_identity_key("urn:epigraph:doc:some-title")
        );
        assert_ne!(
            document_identity_key("10.5555/a"),
            document_identity_key("10.5555/b")
        );
        for none in [
            "",
            "  ",
            "doi:",
            "https://doi.org",
            "doi.org/",
            "unknown",
            "doi:n/a",
            "https://example.org/articles/10.5555/x",
        ] {
            assert_eq!(document_identity_key(none), None, "{none:?}");
        }
    }

    /// Backlog cc71759f: a placeholder behind a DOI resolver prefix, or with
    /// a trailing `/`, is still a placeholder. Spellings are literal, not
    /// built from the shared lists, so emptying a list cannot pass this.
    #[test]
    fn a_prefixed_or_slashed_placeholder_is_a_placeholder() {
        for raw in [
            "unknown",
            " N/A ",
            "",
            "doi:unknown",
            "DOI: unknown",
            "https://doi.org/unknown",
            "HTTPS://DX.DOI.ORG/N/A",
            "doi.org/tbd",
            "doi:https://doi.org/none",
            "unknown/",
            "doi:unknown/",
            "https://doi.org/null/",
            "https://doi.org/",
            "doi:",
            "/",
        ] {
            assert!(is_placeholder_document_key(raw), "{raw:?}");
        }
        for key in [
            "10.5555/unknown",
            "doi:10.5555/unknown",
            "https://doi.org/10.5555/n/a",
            "https://example.org/unknown",
            "https://doi.org/about",
            "urn:epigraph:doc:unknown-0123456789abcdef",
            "unknown-run-7",
        ] {
            assert!(!is_placeholder_document_key(key), "{key:?}");
        }
    }

    /// Backlog 82ae05b3: an arXiv abs/pdf link, an `arXiv:` id or a bare
    /// arXiv id is one document with the arXiv DOI, stored as the arXiv DOI
    /// (the spelling the ingest's uri branch already stores), version
    /// dropped. Synthetic ids.
    #[test]
    fn every_arxiv_spelling_canonicalizes_to_the_arxiv_doi() {
        for raw in [
            "https://arxiv.org/abs/2601.01234",
            "http://arxiv.org/abs/2601.01234",
            "HTTPS://ARXIV.ORG/ABS/2601.01234",
            "https://www.arxiv.org/abs/2601.01234v3",
            "https://export.arxiv.org/abs/2601.01234/",
            "https://arxiv.org/abs/2601.01234?context=cs",
            "https://arxiv.org/abs/2601.01234v2#comments",
            "arxiv.org/abs/2601.01234",
            "https://arxiv.org/pdf/2601.01234",
            "https://arxiv.org/pdf/2601.01234v2.pdf",
            "arXiv:2601.01234",
            "ARXIV: 2601.01234v1",
            "2601.01234",
            " 2601.01234v12 ",
            "10.48550/arXiv.2601.01234",
            "https://doi.org/10.48550/arXiv.2601.01234",
        ] {
            assert_eq!(
                canonical_document_key(raw),
                "10.48550/arXiv.2601.01234",
                "{raw:?}"
            );
        }
        // Five-digit sequence numbers (arXiv ids from 2015 on).
        assert_eq!(
            canonical_document_key("https://arxiv.org/abs/2512.12345v4"),
            "10.48550/arXiv.2512.12345"
        );
        // Anchored: an arXiv-shaped digit run inside another key, another
        // arXiv page, or a malformed id is not an arXiv identity.
        for raw in [
            "https://example.org/2601.01234",
            "https://example.org/arxiv.org/abs/2601.01234",
            "https://arxiv.org/list/2601.01234",
            "urn:epigraph:doc:2601.01234",
            "2601.123",
            "2601.123456",
            "20261.01234",
            "2601.01234v",
            "2601.01234vx",
            "arXiv:hep-th/9913001",
            "arXiv:hep-th/990100",
            "reports/9901001",
            "report-2026.1102",
            // Date-shaped: the YYMM half names no month.
            "2026.1102",
            "2600.01234",
            "https://arxiv.org/abs/2613.01234",
        ] {
            assert_eq!(canonical_document_key(raw), raw, "{raw:?}");
        }
    }

    /// An old-style arXiv paper has one key, whatever names it, and a lookup
    /// by that key reaches a row stored under the paper's plain link.
    #[test]
    fn every_old_style_arxiv_spelling_is_one_key() {
        for raw in [
            "https://arxiv.org/abs/hep-th/9901001",
            "https://arxiv.org/abs/hep-th/9901001v2",
            "https://arxiv.org/pdf/hep-th/9901001v2.pdf",
            "arXiv:hep-th/9901001",
            "hep-th/9901001v1",
            "10.48550/arXiv.hep-th/9901001",
            "https://doi.org/10.48550/arXiv.hep-th/9901001v2",
            "https://doi.org/10.48550/ARXIV.HEP-TH/9901001/",
        ] {
            let s = document_key_spellings(raw);
            assert_eq!(s[0], "10.48550/arXiv.hep-th/9901001", "{raw:?}");
            assert!(
                s.contains(&"https://arxiv.org/abs/hep-th/9901001".to_string()),
                "{raw:?}: {s:?}"
            );
        }
        assert_eq!(
            canonical_document_key("https://arxiv.org/abs/math.GT/0309136"),
            canonical_document_key("https://arxiv.org/abs/math/0309136v1"),
        );
    }

    /// What a link carries behind its DOI is no part of the DOI; what a DOI
    /// itself holds is.
    #[test]
    fn a_doi_links_query_fragment_and_slash_are_not_the_key() {
        for tail in ["", "/", "?download=1", "#sec1", "/?a=1#b"] {
            for link in ["https://doi.org/", "doi.org/", "https://pubs.example/doi/"] {
                let raw = format!("{link}{BARE}{tail}");
                assert_eq!(canonical_document_key(&raw), BARE, "{raw:?}");
            }
        }
        // No link: the DOI as given.
        let sici = "10.1002/(SICI)1097-0000(199901)1:1<1::AID-X1>3.0.CO;2-#";
        for raw in [sici.to_string(), format!("https://doi.org/{sici}")] {
            assert_eq!(canonical_document_key(&raw), sici);
        }
        assert_eq!(canonical_document_key("10.5555/a?b"), "10.5555/a?b");
        // A page that is no DOI keeps its whole address.
        let page = "https://example.org/report/?id=7#top";
        assert_eq!(canonical_document_key(page), page);
    }

    #[test]
    fn a_publishers_doi_path_names_the_doi() {
        for (raw, key) in [
            ("https://pubs.example/doi/10.5555/a.1", "10.5555/a.1"),
            ("https://pubs.example/doi/pdf/10.5555/a.1", "10.5555/a.1"),
            ("HTTPS://PUBS.EXAMPLE/DOI/FULL/10.5555/a.B", "10.5555/a.B"),
            ("https://pubs.example/doi/10.5555/a.1/full", "10.5555/a.1"),
            ("https://pubs.example/doi/10.5555/a/b/FULL/", "10.5555/a/b"),
            (
                "https://pubs.example/doi/10.5555/a.1/full?x=1",
                "10.5555/a.1",
            ),
            // `full` is the DOI's own here: the whole suffix, part of a
            // segment, not the last segment, or no publisher's page.
            ("https://pubs.example/doi/10.5555/full", "10.5555/full"),
            ("https://pubs.example/doi/10.5555/a.full", "10.5555/a.full"),
            ("https://pubs.example/doi/10.5555/full/a", "10.5555/full/a"),
            ("https://doi.org/10.5555/a.1/full", "10.5555/a.1/full"),
            ("10.5555/a.1/full", "10.5555/a.1/full"),
        ] {
            assert_eq!(canonical_document_key(raw), key, "{raw:?}");
        }
        for raw in [
            "https://pubs.example/doi/suppl/10.5555/a.1",
            "https://pubs.example/doi/suppl/10.5555/a.1/file.zip",
            "https://pubs.example/doi/about",
            "https://pubs.example/articles/10.5555/a.1",
        ] {
            assert_eq!(canonical_document_key(raw), raw, "{raw:?}");
        }
    }

    #[test]
    fn an_encoded_slash_in_a_link_is_a_slash() {
        for (raw, key) in [
            ("https://doi.org/10.5555%2Fa.1", "10.5555/a.1"),
            ("https://doi.org/10.5555%2fa%2Fb?x=1", "10.5555/a/b"),
            ("doi.org/10.5555%2Fa.1", "10.5555/a.1"),
            ("https://pubs.example/doi/pdf/10.5555%2Fa.1", "10.5555/a.1"),
            (
                "https://doi.org/10.48550%2FarXiv.2601.01234v2",
                "10.48550/arXiv.2601.01234",
            ),
            // The DOI's own `%2F`, as a link has to write it.
            ("https://doi.org/10.5555/a%252Fb", "10.5555/a%252Fb"),
            // No link, or no DOI: as given.
            ("10.5555/a%2Fb", "10.5555/a%2Fb"),
            (
                "https://example.org/get?file=x%2Fy",
                "https://example.org/get?file=x%2Fy",
            ),
            (
                "https://example.org/x%2Fy#top",
                "https://example.org/x%2Fy#top",
            ),
        ] {
            assert_eq!(canonical_document_key(raw), key, "{raw:?}");
        }
    }

    #[test]
    fn an_arxiv_id_within_a_key_is_a_whole_run_and_a_possible_month() {
        for (s, id) in [
            ("https://x.example/arXiv:2606.04990v2", Some("2606.04990")),
            ("https://x.example/1.2/2606.0499", Some("2606.0499")),
            ("https://x.example/2613.04990", None),
            ("https://x.example/3292500.3330701", None),
            ("https://x.example/2606.049901", None),
            ("2606.", None),
        ] {
            assert_eq!(arxiv_id_within(s).as_deref(), id, "{s:?}");
        }
    }

    /// Backlog 82ae05b3: a lookup by the arXiv DOI still reaches a row an
    /// older writer stored under a raw arXiv spelling (exact match), so a
    /// duplicate keyed that way stays findable until it is merged.
    #[test]
    fn an_arxiv_doi_lookup_covers_the_legacy_arxiv_spellings() {
        let s = document_key_spellings("https://arxiv.org/abs/2601.01234v2");
        assert_eq!(s[0], "10.48550/arXiv.2601.01234");
        assert_eq!(s[1], "https://arxiv.org/abs/2601.01234v2", "as given");
        for legacy in [
            "https://arxiv.org/abs/2601.01234",
            "http://arxiv.org/abs/2601.01234",
            "arxiv.org/abs/2601.01234",
            "https://arxiv.org/pdf/2601.01234",
            "https://arxiv.org/pdf/2601.01234.pdf",
            "arXiv:2601.01234",
            "2601.01234",
            "https://doi.org/10.48550/arXiv.2601.01234",
        ] {
            assert_eq!(
                s.iter().filter(|x| *x == legacy).count(),
                1,
                "{legacy} exactly once in {s:?}"
            );
        }
        // The same set from the canonical key itself.
        let from_doi = document_key_spellings("10.48550/arXiv.2601.01234");
        assert!(from_doi.contains(&"https://arxiv.org/abs/2601.01234".to_string()));
        // An ordinary DOI gains no arXiv spelling.
        assert!(!document_key_spellings(BARE)
            .iter()
            .any(|x| x.to_ascii_lowercase().contains("arxiv")));
    }

    /// The arXiv DOI as an older writer stored it keeps the caller's letter
    /// case (`10.48550/ARXIV.<id>` from DataCite, `10.48550/arxiv.<id>` from
    /// arXiv's BibTeX), which the canonical `10.48550/arXiv.<id>` neither
    /// equals nor ends in; every spelling of the document must still list it.
    #[test]
    fn an_arxiv_doi_lookup_covers_the_stored_letter_case_of_the_arxiv_doi() {
        let id = "2401.00001";
        for raw in [
            "https://doi.org/10.48550/ARXIV.2401.00001",
            "doi:10.48550/arxiv.2401.00001",
            "10.48550/Arxiv.2401.00001",
            "arXiv:2401.00001",
            "https://arxiv.org/abs/2401.00001v3",
            "10.48550/arXiv.2401.00001",
        ] {
            let s = document_key_spellings(raw);
            assert_eq!(s[0], format!("10.48550/arXiv.{id}"), "{raw:?}");
            for stored in [
                format!("10.48550/ARXIV.{id}"),
                format!("10.48550/arxiv.{id}"),
                format!("https://doi.org/10.48550/ARXIV.{id}"),
                format!("doi:10.48550/arxiv.{id}"),
            ] {
                assert_eq!(
                    s.iter().filter(|x| **x == stored).count(),
                    1,
                    "{raw:?} must list {stored:?} exactly once: {s:?}"
                );
            }
        }
        // The caller's own letter case, whatever it is, behind its prefix.
        assert!(
            document_key_spellings("https://doi.org/10.48550/ArXiV.2401.00001")
                .contains(&"10.48550/ArXiV.2401.00001".to_string())
        );
    }

    #[test]
    fn a_non_doi_key_has_exactly_one_spelling() {
        assert_eq!(
            document_key_spellings("https://doi.org/about"),
            vec!["https://doi.org/about".to_string()]
        );
    }
}
