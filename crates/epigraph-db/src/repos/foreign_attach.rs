//! Writes by a NON-OWNER onto a public claim (migration 114).
//!
//! An agent may attach evidence, a DS mass function or a reasoning trace to a
//! PUBLIC claim whose owning group it cannot write (in production, almost every
//! claim is owned by the memberless world group). Migration 114 splits what
//! such a write touches into two kinds:
//!
//! * **Per-writer rows** — `evidence`, `mass_functions`, `reasoning_traces`.
//!   The `<table>_attach_writer` trigger owns them by the WRITER's group
//!   (`writer_owned = true`) with no change on the Rust side: the ordinary
//!   INSERT lands.
//! * **Per-claim aggregates** — the `claim_frames` assignment and the DS cache
//!   columns on the `claims` row. These stay owned by the CLAIM's group, so a
//!   non-owner reaches them only through migration 114's audited
//!   `SECURITY DEFINER` functions (`epigraph_foreign_*`). They never write
//!   `truth_value`, `labels` or `content`.
//!
//! This module holds the one predicate that decides which path an aggregate
//! write takes, so every caller asks the same question. It is TRUE only when
//! the session is not privileged (superuser, BYPASSRLS, a maintenance member),
//! carries a principal (an UNSTAMPED session has no writer to attribute the
//! write to, so it keeps the pre-114 answer: 077's refusal), can READ the claim
//! (the read is the session's own, RLS-filtered), the claim is `public`, and its
//! owning group is not in the session's writable set, nor one of the teams the
//! session's live human operator writes (migration 392's
//! `epigraph_session_operator_teams`, asked for `evidence_write`): an operated
//! agent's attach to such a claim is the team's own, and 392's policies admit
//! it (backlog bc68d4f8; migration 469 is the trigger half). In every other
//! case — the owner, an admin writing its own group, a maintenance
//! session, a claim the session cannot see, a private claim — the caller's
//! statement is exactly the one it always ran, and fails or succeeds as it
//! always did.

use sqlx::PgConnection;
use uuid::Uuid;

use crate::errors::DbError;

/// The predicate, as a SQL boolean expression over the claim id placeholder
/// `{claim}` (substituted with the caller's `$n`).
///
/// `epigraph_session_is_privileged_writer()` is migration 114's; it is the
/// same test the `<table>_attach_writer` trigger applies, so a row the trigger
/// leaves to the claim's owner is never sent down the definer path, and vice
/// versa. The operator-team arm is 469's too, with one difference: the trigger
/// asks `edge_write` for an edge slot's BBA, this asks `evidence_write` always.
/// They part only for an agent whose armed scopes (370) declare one class and not
/// the other, and then the claim's cache still goes through the definer path.
pub(crate) const FOREIGN_PUBLIC_CLAIM: &str =
    "(NOT public.epigraph_session_is_privileged_writer() \
     AND public.epigraph_principal_id() IS NOT NULL \
     AND EXISTS (SELECT 1 FROM public.claims fc \
                  WHERE fc.id = {claim} AND fc.visibility = 'public' \
                    AND NOT (fc.owner_group_id = ANY (public.epigraph_writable_groups())) \
                    AND NOT (fc.owner_group_id = ANY ((SELECT \
                             public.epigraph_session_operator_teams(ARRAY['evidence_write']) \
                             )::uuid[]))))";

/// [`FOREIGN_PUBLIC_CLAIM`] with its placeholder bound to `param` (e.g. `"$1"`).
pub(crate) fn foreign_public_claim(param: &str) -> String {
    FOREIGN_PUBLIC_CLAIM.replace("{claim}", param)
}

/// Whether this session would attach to `claim_id` as a non-owner: see the
/// module doc. Read on the caller's (stamped) connection, so "can read" is the
/// session's own RLS answer.
///
/// # Errors
/// Returns `DbError::QueryFailed` if the query fails.
pub async fn is_foreign_public_claim(
    conn: &mut PgConnection,
    claim_id: Uuid,
) -> Result<bool, DbError> {
    let sql = format!("SELECT {}", foreign_public_claim("$1"));
    let foreign: bool = sqlx::query_scalar(&sql)
        .bind(claim_id)
        .fetch_one(conn)
        .await?;
    Ok(foreign)
}

/// Whether `claim_id` is a PUBLIC claim of a team this session's live human
/// operator writes, so that evidence attached to it is the team's (migrations
/// 392 and 469). The complement of [`is_foreign_public_claim`] for a session
/// that is not itself a writer of the team, asked with the same scope class.
///
/// # Errors
/// Returns `DbError::QueryFailed` if the query fails.
pub async fn is_operator_team_public_claim(
    conn: &mut PgConnection,
    claim_id: Uuid,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM public.claims c \
                         WHERE c.id = $1 AND c.visibility = 'public' \
                           AND c.owner_group_id = ANY ((SELECT \
                               public.epigraph_session_operator_teams(ARRAY['evidence_write']) \
                               )::uuid[]))",
    )
    .bind(claim_id)
    .fetch_one(conn)
    .await?)
}

/// Whether this session may add evidence to `claim_id` as its OWNER side does,
/// decided without writing an `evidence` row.
///
/// For a writer that stores evidence as a BBA alone, so that it admits exactly
/// whom the `evidence` INSERT admits on a claim that is not foreign-public:
///
/// * a writer of the owning group, or an operated agent of a team its live
///   operator writes (the two arms of `evidence`'s row security), or a
///   privileged session;
/// * under armed declared scopes (370), only with both scopes the open claim
///   asks for, in its order: `evidence_write` for the `evidence` row and
///   `edge_write` for that row's edge to the claim. Neither row is written here
///   and their doors have no counterpart on `mass_functions`, so both are
///   asked here, and answer with their own `AGS01`.
///
/// `false` for a claim this session cannot read.
///
/// # Errors
/// Returns `DbError` if a statement fails or the scope door refuses.
pub async fn may_add_own_evidence(
    conn: &mut PgConnection,
    claim_id: Uuid,
) -> Result<bool, DbError> {
    let row: Option<(Uuid, bool, bool)> = sqlx::query_as(
        "SELECT c.owner_group_id, \
                public.epigraph_session_is_privileged_writer() \
                 OR c.owner_group_id = ANY (public.epigraph_writable_groups()) \
                 OR c.owner_group_id = ANY ((SELECT \
                    public.epigraph_session_operator_teams(NULL::text[]))::uuid[]), \
                EXISTS (SELECT 1 FROM pg_roles app, pg_roles me \
                         WHERE app.rolname = 'epigraph_app' AND me.rolname = current_user \
                           AND NOT me.rolsuper \
                           AND pg_has_role(me.oid, app.oid, 'USAGE')) \
           FROM public.claims c WHERE c.id = $1",
    )
    .bind(claim_id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((owner, may, as_app)) = row else {
        return Ok(false);
    };
    if may && as_app {
        for class in ["evidence_write", "edge_write"] {
            sqlx::query("SELECT public.epigraph_require_session_agent_scope($1, $2)")
                .bind(owner)
                .bind(class)
                .execute(&mut *conn)
                .await?;
        }
    }
    Ok(may)
}
