//! The author nodes the document ingest created, and how it finds them again.
//!
//! An author of a document is a person the ingest knows by ORCID or, without
//! one, by name only. The ingest matches on its OWN record of which author a
//! node is ([`AuthorRecord`]), kept inside the guarded marker of the
//! `authored` edge it writes from each node it creates. It matches neither on
//! a node's `public_key` alone, which identifies a row and not a person, nor
//! on `agents.orcid`, which an agent states about itself: that column is
//! never read or written here, so a profile that states an ORCID, disclosed
//! or not, changes nothing an ingest does or reports.
//!
//! A `team` or `private` ingest's authors are its owning group's own nodes
//! (migration 405), which only that path creates, one per
//! `(scope_group_id, scoped_name_key)`; that row is the record there.

use crate::errors::DbError;
use crate::repos::ingest_written::{
    ingest_written_edge_sql, AUTHOR_NAME_FIELD, AUTHOR_ORCID_FIELD, INGEST_WRITTEN_PROPERTY,
};
use crate::repos::AgentRepository;
use crate::visibility::Viewer;
use epigraph_crypto::did_key::{
    author_name_identity, author_name_key_is_exact, did_key_for_author, group_author_key,
};
use uuid::Uuid;

/// Reads (and the lock) behind the document ingest's author matching.
pub struct IngestAuthorRepository;

/// The authors a document ingest may credit, as far as its request and its
/// document tell before they are looked up
/// ([`IngestAuthorRepository::merge_identities_conn`]).
#[derive(Debug, Default)]
pub struct MayCredit {
    /// The agents its entries give by id.
    pub agents: Vec<Uuid>,
    /// The document's row: every author it lists.
    pub listed_on: Option<Uuid>,
    /// The canonical ORCIDs its entries give.
    pub orcids: Vec<String>,
    /// The [`author_name_identity`] of its entries known by name only.
    pub names: Vec<String>,
    /// The public keys derived from those names.
    pub keys: Vec<Vec<u8>>,
}

/// A corrected author name, as migration 556's
/// `epigraph_correct_author_name` returns it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct AuthorNameCorrection {
    /// The author record.
    pub agent_id: Uuid,
    /// The name it had.
    pub old_name: Option<String>,
    /// The name it has now.
    pub new_name: String,
}

impl IngestAuthorRepository {
    /// The public author node the ingest recorded for this canonical ORCID.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn by_orcid_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &Viewer,
        orcid: &str,
    ) -> Result<Option<Uuid>, DbError> {
        Self::by_record(conn, viewer, AUTHOR_ORCID_FIELD, orcid).await
    }

    /// The public author node the ingest recorded for this normalised name
    /// (known by name only: never a node recorded with an ORCID).
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn by_name_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &Viewer,
        name: &str,
    ) -> Result<Option<Uuid>, DbError> {
        Self::by_record(conn, viewer, AUTHOR_NAME_FIELD, name).await
    }

    /// Whether or not the recording edge is still in force: a retracted
    /// authorship says the node did not write that paper, not that it is
    /// somebody else. The containment test can use the GIN index on
    /// `edges.properties` only on a connection row security does not apply
    /// to; under it the planner tests row by row (the operator is not
    /// leakproof), so a lookup reads the `authored` edges and its cost grows
    /// with them. The oldest node wins, so a pair left by a race an
    /// operator has to resolve is at least read the same way every time.
    async fn by_record(
        conn: &mut sqlx::PgConnection,
        viewer: &Viewer,
        field: &str,
        value: &str,
    ) -> Result<Option<Uuid>, DbError> {
        let sql = viewer.splice(
            "SELECT a.id FROM edges e JOIN agents a ON a.id = e.source_id \
              WHERE e.properties @> $1 \
                AND e.source_type = 'agent' AND e.target_type = 'paper' \
                AND e.relationship = 'authored' AND a.scope_group_id IS NULL \
                /* {EDGE_VISIBILITY:e} */ \
              ORDER BY a.created_at, a.id LIMIT 1",
            2,
        );
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql)
            .bind(serde_json::json!({ INGEST_WRITTEN_PROPERTY: { field: value } }));
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_optional(&mut *conn).await?)
    }

    /// Which of `agents` the ingest recorded as an author it created, by ORCID
    /// or by name, on an edge `viewer` may read.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn recorded_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &Viewer,
        agents: &[Uuid],
    ) -> Result<Vec<Uuid>, DbError> {
        if agents.is_empty() {
            return Ok(Vec::new());
        }
        let sql = viewer.splice(
            &format!(
                "SELECT DISTINCT e.source_id FROM edges e \
                  WHERE e.source_id = ANY($1::uuid[]) AND e.source_type = 'agent' \
                    AND e.target_type = 'paper' AND e.relationship = 'authored' \
                    AND (e.properties -> '{INGEST_WRITTEN_PROPERTY}') \
                        ?| $2::text[] \
                    /* {{EDGE_VISIBILITY:e}} */"
            ),
            3,
        );
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql)
            .bind(agents)
            .bind([AUTHOR_ORCID_FIELD, AUTHOR_NAME_FIELD]);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(&mut *conn).await?)
    }

    /// Whether the ingest recorded `agent` as an author it created on an edge
    /// that is PUBLIC, whatever else `viewer` may read: a caller whose groups
    /// hold a private record is answered as one who cannot see it.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn publicly_recorded_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &Viewer,
        agent: Uuid,
    ) -> Result<bool, DbError> {
        let sql = viewer.splice(
            &format!(
                "SELECT EXISTS (SELECT 1 FROM edges e \
                  WHERE e.source_id = $1 AND e.source_type = 'agent' \
                    AND e.target_type = 'paper' AND e.relationship = 'authored' \
                    AND (e.properties -> '{INGEST_WRITTEN_PROPERTY}') \
                        ?| $2::text[] \
                    AND e.visibility = 'public' \
                    /* {{EDGE_VISIBILITY:e}} */)"
            ),
            3,
        );
        let mut q = sqlx::query_scalar::<_, bool>(&sql)
            .bind(agent)
            .bind([AUTHOR_ORCID_FIELD, AUTHOR_NAME_FIELD]);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_one(&mut *conn).await?)
    }

    /// Whether the ingest created `agent`, for a node older than
    /// [`AuthorRecord`]: on an ingest-written, name-path `authored` edge of
    /// it, either of two marks of ONE transaction, the walk's, having made both
    /// the node and the document's rows.
    ///
    /// * The edge is no younger than the node. An edge not signed at INSERT
    ///   carries its transaction's start, and the walk made the node after
    ///   that; a node that was there before the ingest began is older than
    ///   every edge the ingest gave it.
    /// * The node's `agent.registered` event and the paper row carry the same
    ///   transaction start, to the microsecond. This is the mark on an edge
    ///   signed at INSERT, which carries the later instant of its signing.
    ///   Neither timestamp is a caller's to choose.
    ///
    /// Neither holds for a node from before the walk ran in one transaction
    /// (the paper, the node and the edge were committed one by one, each with
    /// a time of its own), nor for one made by a RE-ingest whose edge was
    /// signed: those are not vouched for here.
    ///
    /// The marks are evidence, not proof: they compare times, and those need
    /// not come from one clock.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn created_by_ingest_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &Viewer,
        agent: Uuid,
    ) -> Result<bool, DbError> {
        let sql = viewer.splice(
            &format!(
                "SELECT EXISTS (SELECT 1 FROM edges e JOIN agents a ON a.id = e.source_id \
                   JOIN papers p ON p.id = e.target_id \
                  WHERE e.source_id = $1 AND e.source_type = 'agent' \
                    AND e.target_type = 'paper' AND e.relationship = 'authored' \
                    AND {marked} AND NOT (e.properties ? '{explicit}') \
                    AND (e.created_at <= a.created_at \
                         OR EXISTS (SELECT 1 FROM events ev \
                                     WHERE ev.created_at = p.created_at \
                                       AND ev.event_type = 'agent.registered' \
                                       AND ev.actor_id = a.id)) \
                    /* {{EDGE_VISIBILITY:e}} */)",
                marked = ingest_written_edge_sql("e"),
                explicit = crate::AUTHORED_EXPLICIT_KEY,
            ),
            2,
        );
        let mut q = sqlx::query_scalar::<_, bool>(&sql).bind(agent);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_one(&mut *conn).await?)
    }

    /// The node holding `key`, with its stored name: the public node whose
    /// `public_key` it is, or `scope`'s own node keyed by it. The name is for
    /// comparing with the document's spelling, never for output.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn key_holder_conn(
        conn: &mut sqlx::PgConnection,
        scope: Option<Uuid>,
        key: &[u8; 32],
    ) -> Result<Option<(Uuid, Option<String>)>, DbError> {
        Ok(sqlx::query_as(
            "SELECT id, display_name FROM agents \
              WHERE ($1::uuid IS NULL AND public_key = $2 AND scope_group_id IS NULL) \
                 OR (scope_group_id = $1 AND scoped_name_key = $2)",
        )
        .bind(scope)
        .bind(key.as_slice())
        .fetch_optional(&mut *conn)
        .await?)
    }

    /// Those of `claims` that an edge of `group`'s credits `agent` with (an
    /// `asserts` edge), as `viewer` sees it. A public claim's author edge is
    /// not the group's, so authorship of a public claim does not count.
    ///
    /// A retracted credit counts, on purpose: an evolved step closes its
    /// edges, and the edge writer never writes a closed one again.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn asserted_in_group_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &Viewer,
        agent: Uuid,
        claims: &[Uuid],
        group: Uuid,
    ) -> Result<Vec<Uuid>, DbError> {
        let sql = viewer.splice(
            "SELECT DISTINCT e.target_id FROM edges e \
               WHERE e.source_id = $1 AND e.source_type = 'agent' \
                 AND e.target_id = ANY($2::uuid[]) AND e.target_type = 'claim' \
                 AND e.relationship = 'asserts' \
                 AND e.visibility = 'group' AND e.owner_group_id = $3 \
                 /* {EDGE_VISIBILITY:e} */",
            4,
        );
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql)
            .bind(agent)
            .bind(claims)
            .bind(group);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(&mut *conn).await?)
    }

    /// `group`'s own node for an author known by name only, if it has one: the
    /// node under the name's group key, or one under the key derived from the
    /// name alone whose stored name is this name (that key is one key for
    /// several names).
    ///
    /// Every ingest that credits a group's author finds the node here, so a
    /// name has one node per group whatever kind of ingest wrote it.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if a read fails.
    pub async fn group_name_node_conn(
        conn: &mut sqlx::PgConnection,
        group: Uuid,
        name: &str,
    ) -> Result<Option<Uuid>, DbError> {
        if let Some((id, _)) =
            Self::key_holder_conn(conn, Some(group), &group_author_key(None, name)).await?
        {
            return Ok(Some(id));
        }
        let identity = author_name_identity(name);
        Ok(
            Self::key_holder_conn(conn, Some(group), &did_key_for_author(None, name).1)
                .await?
                .filter(|(_, stored)| {
                    stored.as_deref().map(author_name_identity).as_ref() == Some(&identity)
                })
                .map(|(id, _)| id),
        )
    }

    /// Create `group`'s own node for an author known by name only, where
    /// [`Self::group_name_node_conn`] finds none. Called under
    /// [`Self::lock_identities_conn`], after looking again.
    ///
    /// # Errors
    /// As [`AgentRepository::create_group_author_conn`].
    pub async fn create_group_name_node_conn(
        conn: &mut sqlx::PgConnection,
        group: Uuid,
        name: &str,
    ) -> Result<Uuid, DbError> {
        let name_key = did_key_for_author(None, name).1;
        let key = if author_name_key_is_exact(name)
            && Self::key_holder_conn(conn, Some(group), &name_key)
                .await?
                .is_none()
        {
            name_key
        } else {
            group_author_key(None, name)
        };
        AgentRepository::create_group_author_conn(conn, group, &key, name).await
    }

    /// The public node a public workflow credits for an author known by name
    /// only, if there is one: the node stored under the name's own key
    /// ([`group_author_key`]) or, from before that key was used here, the
    /// holder of the key derived from the name.
    ///
    /// Holding a key does not make a node this author's. The name's own key is
    /// a hash with no private half, so nobody can prove it and only the server
    /// stores a row under it as `seed-derived`. The derived key is one key for
    /// several names, and anyone can compute its private half: its holder
    /// counts only when it has this name, or was registered under it, and an
    /// ingest made it, by the document ingest's public record or marks
    /// ([`Self::created_by_ingest_conn`]) or by a workflow's.
    ///
    /// Only public rows are asked, whatever the caller may read, so every
    /// caller gets one answer.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if a read fails.
    pub async fn public_name_node_conn(
        conn: &mut sqlx::PgConnection,
        name: &str,
    ) -> Result<Option<Uuid>, DbError> {
        if let Some(id) =
            AgentRepository::public_identifier_conn(conn, &group_author_key(None, name)).await?
        {
            return Ok(Some(id));
        }
        let Some((id, stored)) =
            Self::key_holder_conn(conn, None, &did_key_for_author(None, name).1).await?
        else {
            return Ok(None);
        };
        let identity = author_name_identity(name);
        let is_name =
            |stored: Option<&str>| stored.map(author_name_identity).as_ref() == Some(&identity);
        if !is_name(stored.as_deref())
            && !is_name(Self::registered_name_conn(conn, id).await?.as_deref())
        {
            return Ok(None);
        }
        let public = Viewer::public_only();
        let made = Self::publicly_recorded_conn(conn, &public, id).await?
            || Self::created_by_ingest_conn(conn, &public, id).await?
            || Self::created_by_workflow_conn(conn, &public, id).await?;
        Ok(made.then_some(id))
    }

    /// Whether a workflow ingest created `agent`: it is credited with a claim
    /// of a workflow, and its `agent.registered` event and that workflow's row
    /// carry the same transaction start, to the microsecond. The counterpart of
    /// [`Self::created_by_ingest_conn`], and evidence of the same kind.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    async fn created_by_workflow_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &Viewer,
        agent: Uuid,
    ) -> Result<bool, DbError> {
        let sql = viewer.splice(
            "SELECT EXISTS (SELECT 1 FROM events ev \
               JOIN workflows w ON w.created_at = ev.created_at \
               JOIN edges x ON x.source_id = w.id AND x.source_type = 'workflow' \
                           AND x.target_type = 'claim' AND x.relationship = 'executes' \
               JOIN edges e ON e.target_id = x.target_id AND e.target_type = 'claim' \
                           AND e.source_id = ev.actor_id AND e.source_type = 'agent' \
                           AND e.relationship = 'asserts' \
              WHERE ev.actor_id = $1 AND ev.event_type = 'agent.registered' \
                AND e.properties ->> 'source' = 'workflow_attribution' \
                /* {VISIBILITY:w} */ /* {EDGE_VISIBILITY:x} */ /* {EDGE_VISIBILITY:e} */)",
            2,
        );
        let mut q = sqlx::query_scalar::<_, bool>(&sql).bind(agent);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_one(&mut *conn).await?)
    }

    /// Create the public node of an author known by name only, where
    /// [`Self::public_name_node_conn`] finds none. Called under
    /// [`Self::lock_identities_conn`], after looking again.
    ///
    /// # Errors
    /// As [`AgentRepository::create_public_identifier_conn`].
    pub async fn create_public_name_node_conn(
        conn: &mut sqlx::PgConnection,
        name: &str,
    ) -> Result<Uuid, DbError> {
        let node = epigraph_core::Agent::new(group_author_key(None, name), Some(name.to_string()));
        AgentRepository::create_public_identifier_conn(conn, node).await
    }

    /// The name `agent` had when it was registered, from its oldest
    /// `agent.registered` event. For comparing with a document's spelling when
    /// the node was renamed since, never for output.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn registered_name_conn(
        conn: &mut sqlx::PgConnection,
        agent: Uuid,
    ) -> Result<Option<String>, DbError> {
        Ok(sqlx::query_scalar::<_, Option<String>>(
            "SELECT payload ->> 'display_name' FROM events \
              WHERE event_type = 'agent.registered' AND actor_id = $1 \
              ORDER BY created_at, graph_version LIMIT 1",
        )
        .bind(agent)
        .fetch_optional(&mut *conn)
        .await?
        .flatten())
    }

    /// Correct the name of `author`, a public author record of a document
    /// ingest, through migration 556's `epigraph_correct_author_name`, on
    /// `conn` (a transaction stamped from the caller's viewer; the caller
    /// commits). The definer decides who may (a live instance admin) and
    /// writes the audit row.
    ///
    /// Only the shown name changes. The ingest goes on finding the author by
    /// the ORCID or the original name it recorded, not by the corrected name.
    ///
    /// # Errors
    /// `DbError::Refused`: `Authority` for a caller that is not a live instance
    /// admin (AIL01); `Input` for a missing or unusable name or reason, or an
    /// id that is no public author record (AIL02), and for a record that is not
    /// known to be only one person's or was merged into another (AIL03). Nothing is changed on
    /// any of them. `DbError::QueryFailed` otherwise.
    pub async fn correct_name_conn(
        conn: &mut sqlx::PgConnection,
        author: Uuid,
        name: &str,
        reason: &str,
    ) -> Result<AuthorNameCorrection, DbError> {
        let (agent_id, old_name, new_name) = sqlx::query_as(
            "SELECT agent_id, old_name, new_name \
               FROM public.epigraph_correct_author_name($1, $2, $3)",
        )
        .bind(author)
        .bind(name)
        .bind(reason)
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| DbError::from_definer(e, crate::refusal_codes::Family::Ail))?;
        Ok(AuthorNameCorrection {
            agent_id,
            old_name,
            new_name,
        })
    }

    /// The [`Self::lock_identities_conn`] name of an author known by name only,
    /// by its [`author_name_identity`], in `scope` (`None`: the public nodes).
    #[must_use]
    pub fn name_lock(scope: Option<Uuid>, identity: &str) -> String {
        let scope = scope.map_or_else(|| "public".to_string(), |g| g.to_string());
        format!("{scope}:name:{identity}")
    }

    /// The identities (as [`Self::name_lock`] writes them) under which the
    /// public author records that `may` names are publicly recorded: the locks
    /// migration 517's `epigraph_merge_authors` takes to merge any of them
    /// away, which [`Self::hold_identities_conn`] takes shared. A record known
    /// by an ORCID and by a name has both, so whichever of the two an ingest is
    /// given, it and the merge meet. Whether or not the recording edge is in
    /// force, as the merge reads them. One pass over the `authored` edges,
    /// however many authors there are.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn merge_identities_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &Viewer,
        may: &MayCredit,
    ) -> Result<Vec<String>, DbError> {
        let sql = viewer.splice(
            &format!(
                "WITH author AS ( \
                     SELECT g.id FROM unnest($1::uuid[]) g(id) \
                     UNION SELECT public.epigraph_agent_merged_into(g.id) \
                             FROM unnest($1::uuid[]) g(id) \
                     UNION SELECT e.source_id FROM edges e \
                            WHERE e.target_id = $2 AND e.target_type = 'paper' \
                              AND e.source_type = 'agent' AND e.relationship = 'authored' \
                              /* {{EDGE_VISIBILITY:e}} */ \
                     UNION SELECT a.id FROM agents a WHERE a.public_key = ANY($3::bytea[]) \
                     UNION SELECT r.source_id FROM edges r \
                            WHERE cardinality($4::text[]) + cardinality($5::text[]) > 0 \
                              AND r.source_type = 'agent' AND r.target_type = 'paper' \
                              AND r.relationship = 'authored' \
                              AND (r.properties -> '{INGEST_WRITTEN_PROPERTY}' \
                                     ->> '{AUTHOR_ORCID_FIELD}' = ANY($4) \
                                OR r.properties -> '{INGEST_WRITTEN_PROPERTY}' \
                                     ->> '{AUTHOR_NAME_FIELD}' = ANY($5)) \
                              /* {{EDGE_VISIBILITY:r}} */) \
                 SELECT DISTINCT 'public:' || i.kind || ':' || i.value \
                   FROM author \
                   JOIN agents a ON a.id = author.id AND a.scope_group_id IS NULL \
                   JOIN edges p ON p.source_id = a.id AND p.source_type = 'agent' \
                               AND p.target_type = 'paper' AND p.relationship = 'authored' \
                               AND p.visibility = 'public' /* {{EDGE_VISIBILITY:p}} */ \
                  CROSS JOIN LATERAL (VALUES \
                        ('orcid', p.properties -> '{INGEST_WRITTEN_PROPERTY}' \
                                    ->> '{AUTHOR_ORCID_FIELD}'), \
                        ('name', p.properties -> '{INGEST_WRITTEN_PROPERTY}' \
                                    ->> '{AUTHOR_NAME_FIELD}')) i(kind, value) \
                  WHERE i.value IS NOT NULL"
            ),
            6,
        );
        let mut q = sqlx::query_scalar::<_, String>(&sql)
            .bind(&may.agents)
            .bind(may.listed_on)
            .bind(&may.keys)
            .bind(&may.orcids)
            .bind(&may.names);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(&mut *conn).await?)
    }

    /// Hold off a person's merge of two public author records (migration 517's
    /// `epigraph_merge_authors`) while this ingest credits an author known by
    /// one of `identities`, until `conn`'s transaction ends. Shared, so ingests
    /// do not wait for each other; under a name of its own, so that none has to
    /// raise it to the lock of [`Self::lock_identities_conn`]. The first lock of
    /// an ingest, all of them in this one call ("The order of all locks" on
    /// `ClaimRepository::lock_content_hash_agent`), and before the first
    /// look-up: a merge that was running is then committed and seen.
    ///
    /// # Errors
    /// [`crate::errors::lock_conflict_refusal`] when a merge kept one of them
    /// for the session's whole `statement_timeout`; `DbError::QueryFailed` if
    /// the statement fails.
    pub async fn hold_identities_conn(
        conn: &mut sqlx::PgConnection,
        identities: &[String],
    ) -> Result<(), DbError> {
        let mut sorted = identities.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        sqlx::query(
            "SELECT pg_advisory_xact_lock_shared( \
                        hashtextextended('epigraph:author-merge:' || i, 0)) \
               FROM unnest($1::text[]) i",
        )
        .bind(&sorted)
        .execute(&mut *conn)
        .await
        .map_err(crate::errors::lock_wait_error)?;
        Ok(())
    }

    /// Serialise ingests that are about to create the node of one of
    /// `identities`, until `conn`'s transaction ends. All at once and in one
    /// order, so two ingests sharing several authors cannot deadlock. Re-read
    /// after it: another ingest may have committed the node meanwhile.
    ///
    /// # Errors
    /// [`crate::errors::lock_conflict_refusal`] when another ingest kept one of
    /// them for the session's whole `statement_timeout`; `DbError::QueryFailed`
    /// if the statement fails.
    pub async fn lock_identities_conn(
        conn: &mut sqlx::PgConnection,
        identities: &[String],
    ) -> Result<(), DbError> {
        let mut sorted: Vec<&String> = identities.iter().collect();
        sorted.sort_unstable();
        sorted.dedup();
        for identity in sorted {
            sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                .bind(format!("epigraph:ingest-author:{identity}"))
                .execute(&mut *conn)
                .await
                .map_err(crate::errors::lock_wait_error)?;
        }
        Ok(())
    }
}
