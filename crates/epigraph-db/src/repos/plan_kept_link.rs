//! The private links with no declaration that belonged to a group neither end was
//! private to when a privatization plan moved an end (`plan_kept_links`, migration 546).
//!
//! While an end is moved, such a link keeps its own groups and is asked for
//! those of its ends as well: its pair stands in for the declaration it does not
//! have. That cannot be undone from the link alone, so the plan's job records
//! what it was. Read and written by that job only, in its maintenance
//! transaction.
//!
//! The job reads the private links first, `FOR SHARE` and in id order, whether or not
//! a plan recorded them: it writes a pair it read before, so nobody may restate,
//! re-own, publish or retire a link between that read and the job's write, and a
//! change under way is waited for and then read. `FOR SHARE` does that. A stronger
//! lock would also wait for evidence being written, which holds its link `FOR SHARE`
//! (`EdgeRepository::lock_in_force`), at every link the job leaves as it is. A link
//! the job does write is upgraded by that write, and only there is evidence waited
//! for. (One batch runs at a time, `PrivatizationRepository::begin_batch_conn`, so no
//! other batch shares these locks and waits to upgrade as well.)
//!
//! Before its first link the job takes the lock on `edges` that its writes need
//! ([`lock_edges_for_writes_conn`]), and it takes that after its claims.

use sqlx::PgConnection;
use uuid::Uuid;

use crate::errors::DbError;

/// The reserved group without members that marks a held edge (migration 470).
const NOBODY: &str = "'00000000-0000-0000-0000-00000000dead'::uuid";

/// SQL: two `uuid[]` name the same groups, in any order.
fn same_groups(a: &str, b: &str) -> String {
    format!("({a} @> {b} AND {a} <@ {b})")
}

/// SQL: `m.groups`, the groups the two ends of edge `e` are private to: none,
/// one or two. (Scalar sub-selects with a LIMIT: the oracle is estimated at 1000
/// rows, which would have the planner compile the statement.)
const ENDS: &str = "
    CROSS JOIN LATERAL (
          SELECT (SELECT n.g FROM public.epigraph_node_tenancy(e.source_id, e.source_type) n
                   WHERE n.v <> 'public' LIMIT 1) AS s,
                 (SELECT n.g FROM public.epigraph_node_tenancy(e.target_id, e.target_type) n
                   WHERE n.v <> 'public' LIMIT 1) AS t) x
    CROSS JOIN LATERAL (
          SELECT array_remove(ARRAY[COALESCE(x.s, x.t), NULLIF(x.t, COALESCE(x.s, x.t))], NULL) AS groups) m";

/// SQL: `d`, what is left for a link of `owner` and `co` whose ends are private
/// to `groups` (`epigraph_edge_declared_meet`, migration 284).
fn left_for(owner: &str, co: &str, groups: &str) -> String {
    format!(
        "public.epigraph_edge_declared_meet({owner}, {co},
             (CASE WHEN cardinality({groups}) = 0 THEN 'public' ELSE 'group' END)::varchar,
             {groups}[1], {groups}[2])"
    )
}

/// SQL: `tuple` (as `plan_kept_links.stands`) is what the record `k` and ends
/// private to `groups` give.
fn explained(tuple: &str, groups: &str) -> String {
    let same = same_groups(
        &format!("array_remove({tuple}[1:2], NULL)"),
        "array_remove(ARRAY[d.g, d.co], NULL)",
    );
    format!(
        "(SELECT CASE WHEN d.unmet THEN COALESCE({tuple}[2] = {NOBODY}, false) ELSE {same} END
            FROM {} d)",
        left_for("k.origin[1]", "k.origin[2]", groups)
    )
}

/// SQL: the CTE `link`, the ids of the edges at `$1`, at what follows a claim of
/// `$1` (its experiments, their results, the analyses that conclude on it) and
/// at the public plans that execute one: whatever an apply batch over `$1` moves.
const LINK: &str = "
    node AS (
        SELECT unnest($1::uuid[]) AS id
        UNION SELECT a.id FROM public.analyses a WHERE a.concluded_claim_ids && $1
        UNION SELECT h.id FROM public.experiments h WHERE h.hypothesis_id = ANY($1)
        UNION SELECT r.id FROM public.experiment_results r
                JOIN public.experiments h ON h.id = r.experiment_id
               WHERE h.hypothesis_id = ANY($1)
        UNION SELECT w.id FROM public.edges v
                JOIN public.workflows w ON w.id = v.source_id AND w.visibility = 'public'
               WHERE v.source_type = 'workflow' AND v.target_type = 'claim'
                 AND v.relationship = 'executes' AND v.target_id = ANY($1)
    ), link AS (
        SELECT v.id FROM node JOIN public.edges v ON v.source_id = node.id
        UNION SELECT v.id FROM node JOIN public.edges v ON v.target_id = node.id
    )";

/// SQL: edge `e` as `plan_kept_links.stands` has it.
const TUPLE: &str = "ARRAY[e.owner_group_id, e.co_owner_group_id,
           e.declared_owner_group_id, e.declared_co_owner_group_id]";

/// SQL, after [`LINK`]: the CTE `off`, the links of this kind among `link`, locked
/// in id order, with their pair and the groups their ends are private to. One with
/// a record that still explains it stays of this kind when a plan has since given
/// an end to a group of its own.
fn off() -> String {
    let explained = explained("k.stands", "m.groups");
    format!(
        "private AS MATERIALIZED (
            SELECT e.id, e.source_id, e.source_type, e.target_id, e.target_type,
                   e.owner_group_id AS owner, e.co_owner_group_id AS co
              FROM public.edges e
             WHERE e.id IN (SELECT link.id FROM link)
               AND e.visibility = 'group' AND e.declared_owner_group_id IS NULL
             ORDER BY e.id
               FOR SHARE OF e
        ), off AS MATERIALIZED (
            SELECT e.id, e.owner, e.co, m.groups FROM private e {ENDS}
             WHERE NOT array_remove(ARRAY[e.owner, e.co], NULL) <@ m.groups
                OR EXISTS (SELECT 1 FROM public.plan_kept_links k
                            WHERE k.edge_id = e.id
                              AND k.stands = ARRAY[e.owner, e.co, NULL, NULL]
                              AND {explained})
        )"
    )
}

/// One such link as a batch found it.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct PlanKeptLink {
    /// The edge.
    pub edge_id: Uuid,
    /// Its owner.
    pub owner_group_id: Uuid,
    /// Its co-owner.
    pub co_owner_group_id: Option<Uuid>,
    /// The owner it had before the first plan that moved an end. The pair above
    /// can also name a group that only a standing plan's move asked for.
    pub origin_owner: Uuid,
    /// The co-owner it had then.
    pub origin_co_owner: Option<Uuid>,
    /// The groups its two ends were private to.
    pub first_end: Option<Uuid>,
    /// The second of them, when the ends name two.
    pub second_end: Option<Uuid>,
}

/// Before a plan's job locks a link: the lock on `edges` that writing one takes
/// (`ROW EXCLUSIVE`, which every writer of links shares). The operator's commands lock
/// their claims, then `edges` against writers, then links; without this the job would
/// hold links and ask for `edges` only at its first write, and the two would wait for
/// each other. Call it with the claims locked: earlier, it would be held while a claim
/// that such a command has is waited for, and they would meet the other way round.
///
/// # Errors
/// `DbError::QueryFailed` on a failed query.
pub(crate) async fn lock_edges_for_writes_conn(conn: &mut PgConnection) -> Result<(), DbError> {
    sqlx::query("LOCK TABLE public.edges IN ROW EXCLUSIVE MODE")
        .execute(&mut *conn)
        .await
        .map(|_| ())
        .map_err(|source| DbError::QueryFailed { source })
}

impl PlanKeptLink {
    /// Before an apply batch's first write: the links of this kind it can move,
    /// locked in id order, and recorded. A link an earlier plan recorded keeps
    /// that record while it stands as that plan left it and its ends still
    /// account for it; otherwise what it is now is what a revert gives back.
    ///
    /// # Errors
    /// `DbError::QueryFailed` on a failed query.
    pub async fn record(conn: &mut PgConnection, claim_ids: &[Uuid]) -> Result<Vec<Self>, DbError> {
        let explained = explained("EXCLUDED.stands", "EXCLUDED.ends");
        let off = off();
        let sql = format!(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on the plan job's maintenance session.
            WITH {LINK}, {off}, kept AS (
                INSERT INTO public.plan_kept_links AS k (edge_id, origin, ends, stands)
                SELECT o.id, ARRAY[o.owner, o.co], o.groups, ARRAY[o.owner, o.co, NULL, NULL]
                  FROM off o
                    ON CONFLICT (edge_id) DO UPDATE
                   SET (origin, ends, stands, kept_at) = (
                       SELECT CASE WHEN s.same THEN k.origin ELSE EXCLUDED.origin END,
                              CASE WHEN s.same THEN k.ends ELSE EXCLUDED.ends END,
                              EXCLUDED.stands,
                              CASE WHEN s.same THEN k.kept_at ELSE now() END
                         FROM (SELECT k.stands = EXCLUDED.stands AND {explained} AS same) s)
                RETURNING k.edge_id, k.origin
            )
            SELECT o.id AS edge_id, o.owner AS owner_group_id, o.co AS co_owner_group_id,
                   k.origin[1] AS origin_owner, k.origin[2] AS origin_co_owner,
                   o.groups[1] AS first_end, o.groups[2] AS second_end
              FROM off o JOIN kept k ON k.edge_id = o.id ORDER BY o.id"#
        );
        sqlx::query_as(&sql)
            .bind(claim_ids)
            .fetch_all(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })
    }

    /// Once the batch has moved the ends and met their links: each of `links`
    /// with an end that moved keeps its own groups, those it had before the first
    /// plan, and is asked for its ends' as they are now. Where that is more than two
    /// groups it is held, with its own recorded as the declaration (migration 470).
    /// A link that stood on its own groups, every one of which its ends name, already
    /// has their meet, and one whose ends stand as before keeps its pair. None of
    /// `links` had a declaration before the batch: one that has it now was held by
    /// the trigger in this batch. `given` names the links a revert made public
    /// because a plan owes them.
    ///
    /// # Errors
    /// `DbError::QueryFailed` on a failed query.
    pub async fn settle(
        conn: &mut PgConnection,
        links: &[Self],
        given: &[Uuid],
    ) -> Result<(), DbError> {
        if links.is_empty() {
            return Ok(());
        }
        let unmoved = same_groups("m.groups", "array_remove(ARRAY[k.e1, k.e2], NULL)");
        let left = left_for("k.own", "k.own_co", "m.groups");
        let sql = format!(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on the plan job's maintenance session.
            WITH want AS MATERIALIZED (
                SELECT k.id, CASE WHEN u.unmoved THEN k.owner
                                  WHEN d.unmet THEN k.own ELSE d.g END AS owner,
                       CASE WHEN u.unmoved THEN k.co
                            WHEN d.unmet THEN {NOBODY} ELSE d.co END AS co,
                       CASE WHEN d.unmet AND NOT u.unmoved THEN k.own END AS declared,
                       CASE WHEN d.unmet AND NOT u.unmoved THEN k.own_co END AS declared_co
                  FROM unnest($1::uuid[], $2::uuid[], $3::uuid[], $4::uuid[], $5::uuid[],
                              $7::uuid[], $8::uuid[])
                         AS k(id, owner, co, e1, e2, own, own_co)
                  JOIN public.edges e ON e.id = k.id
                  {ENDS}
                 CROSS JOIN LATERAL {left} d
                 CROSS JOIN LATERAL (SELECT {unmoved} AS unmoved) u
                 WHERE NOT k.id = ANY($6)
                   AND NOT (array_remove(ARRAY[k.own, k.own_co], NULL) <@ m.groups
                            AND (k.owner, k.co) IS NOT DISTINCT FROM (k.own, k.own_co))
            )
            UPDATE public.edges e
               SET visibility = 'group', owner_group_id = w.owner, co_owner_group_id = w.co,
                   declared_owner_group_id = w.declared,
                   declared_co_owner_group_id = w.declared_co
              FROM want w
             WHERE e.id = w.id
               AND (e.visibility, e.owner_group_id, e.co_owner_group_id,
                    e.declared_owner_group_id, e.declared_co_owner_group_id)
                   IS DISTINCT FROM ('group', w.owner, w.co, w.declared, w.declared_co)"#
        );
        let ids: Vec<Uuid> = links.iter().map(|l| l.edge_id).collect();
        let column = |of: fn(&Self) -> Option<Uuid>| links.iter().map(of).collect::<Vec<_>>();
        sqlx::query(&sql)
            .bind(&ids)
            .bind(column(|l| Some(l.owner_group_id)))
            .bind(column(|l| l.co_owner_group_id))
            .bind(column(|l| l.first_end))
            .bind(column(|l| l.second_end))
            .bind(given)
            .bind(column(|l| Some(l.origin_owner)))
            .bind(column(|l| l.origin_co_owner))
            .execute(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;
        Self::note(conn, &ids).await
    }

    /// Before a revert's first write, and after [`Self::standing`]: the other links
    /// of this kind at `entity_ids`. They were decided about since the plan moved
    /// an end, or stood so all along; [`Self::settle`] keeps them as they are.
    ///
    /// # Errors
    /// `DbError::QueryFailed` on a failed query.
    pub async fn others(
        conn: &mut PgConnection,
        entity_ids: &[Uuid],
        standing: &[Uuid],
    ) -> Result<Vec<Self>, DbError> {
        let off = off();
        let sql = format!(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on the plan job's maintenance session.
            WITH {LINK}, {off}
            SELECT o.id AS edge_id, o.owner AS owner_group_id, o.co AS co_owner_group_id,
                   o.owner AS origin_owner, o.co AS origin_co_owner,
                   o.groups[1] AS first_end, o.groups[2] AS second_end
              FROM off o WHERE NOT o.id = ANY($2) ORDER BY o.id"#
        );
        sqlx::query_as(&sql)
            .bind(entity_ids)
            .bind(standing)
            .fetch_all(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })
    }

    /// Before a revert's first write: the recorded links at `entity_ids` (claims,
    /// with what follows them, or `workflows` rows) that stand as the job left
    /// them. Any other has been decided about since. Every private link there is
    /// locked first, in id order, after `edges` ([`lock_edges_for_writes_conn`]).
    ///
    /// # Errors
    /// `DbError::QueryFailed` on a failed query.
    pub async fn standing(
        conn: &mut PgConnection,
        entity_ids: &[Uuid],
    ) -> Result<Vec<Uuid>, DbError> {
        lock_edges_for_writes_conn(conn).await?;
        let lock = format!(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on the plan job's maintenance session.
            WITH {LINK}
            SELECT e.id FROM public.edges e
             WHERE e.id IN (SELECT link.id FROM link) AND e.visibility = 'group'
             ORDER BY e.id
               FOR SHARE OF e"#
        );
        sqlx::query(&lock)
            .bind(entity_ids)
            .execute(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;
        let explained = explained("k.stands", "m.groups");
        let sql = format!(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on the plan job's maintenance session.
            WITH {LINK}, kept AS MATERIALIZED (
                SELECT e.id, e.source_id, e.source_type, e.target_id, e.target_type,
                       k.origin, k.stands
                  FROM public.plan_kept_links k JOIN public.edges e ON e.id = k.edge_id
                 WHERE e.id IN (SELECT link.id FROM link)
                   AND e.visibility = 'group' AND k.stands = {TUPLE}
            )
            SELECT e.id FROM (SELECT * FROM kept) e
              JOIN kept k ON k.id = e.id
              {ENDS}
             WHERE {explained}
             ORDER BY e.id"#
        );
        sqlx::query_scalar(&sql)
            .bind(entity_ids)
            .fetch_all(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })
    }

    /// Once the revert has moved the ends back and met their links: each of
    /// `edge_ids` ([`Self::standing`]) is what it was before the first plan when
    /// its ends are too, and its record goes; otherwise it keeps the groups it had
    /// then and is asked for its ends' as they are now. `given` names the links
    /// the revert made public because a plan owes them: only their record goes.
    ///
    /// # Errors
    /// `DbError::QueryFailed` on a failed query.
    pub async fn give_back(
        conn: &mut PgConnection,
        edge_ids: &[Uuid],
        given: &[Uuid],
    ) -> Result<(), DbError> {
        if edge_ids.is_empty() {
            return Ok(());
        }
        let home = same_groups("m.groups", "k.ends");
        let left = left_for("k.origin[1]", "k.origin[2]", "m.groups");
        let sql = format!(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on the plan job's maintenance session.
            WITH want AS MATERIALIZED (
                SELECT e.id, {home} AS home, d.unmet, k.origin, d.g, d.co
                  FROM public.plan_kept_links k JOIN public.edges e ON e.id = k.edge_id
                  {ENDS}
                 CROSS JOIN LATERAL {left} d
                 WHERE k.edge_id = ANY($1) AND NOT k.edge_id = ANY($2)
            ), tuple AS MATERIALIZED (
                SELECT w.id,
                       CASE WHEN w.home OR w.unmet THEN w.origin[1] ELSE w.g END AS owner,
                       CASE WHEN w.home THEN w.origin[2]
                            WHEN w.unmet THEN {NOBODY} ELSE w.co END AS co,
                       CASE WHEN w.unmet AND NOT w.home THEN w.origin[1] END AS declared,
                       CASE WHEN w.unmet AND NOT w.home THEN w.origin[2] END AS declared_co
                  FROM want w
            ), back AS (
                UPDATE public.edges e
                   SET visibility = 'group', owner_group_id = w.owner, co_owner_group_id = w.co,
                       declared_owner_group_id = w.declared,
                       declared_co_owner_group_id = w.declared_co
                  FROM tuple w
                 WHERE e.id = w.id
                   AND (e.visibility, e.owner_group_id, e.co_owner_group_id,
                        e.declared_owner_group_id, e.declared_co_owner_group_id)
                       IS DISTINCT FROM ('group', w.owner, w.co, w.declared, w.declared_co)
            )
            DELETE FROM public.plan_kept_links k
             WHERE k.edge_id = ANY($1)
               AND (k.edge_id = ANY($2) OR k.edge_id IN (SELECT w.id FROM want w WHERE w.home))"#
        );
        sqlx::query(&sql)
            .bind(edge_ids)
            .bind(given)
            .execute(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;
        Self::note(conn, edge_ids).await
    }

    /// Note how the recorded links among `edge_ids` stand now.
    async fn note(conn: &mut PgConnection, edge_ids: &[Uuid]) -> Result<(), DbError> {
        sqlx::query(&format!(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on the plan job's maintenance session.
            UPDATE public.plan_kept_links k SET stands = {TUPLE}
              FROM public.edges e
             WHERE e.id = k.edge_id AND k.edge_id = ANY($1)
               AND k.stands IS DISTINCT FROM {TUPLE}"#
        ))
        .bind(edge_ids)
        .execute(&mut *conn)
        .await
        .map(|_| ())
        .map_err(|source| DbError::QueryFailed { source })
    }
}
