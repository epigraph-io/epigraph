//! Where a CALLER-authored workflow write lands: the owner group, and the
//! visibility, of the rows a workflow ingest or an `add_step` creates.
//!
//! Every workflow write is authored by, and stamped from, the CALLER's own
//! agent (the request's write identity), so the rows it creates must be owned
//! by a group the caller writes. The order, decided here once for every entry
//! point (the call sites handle steps 1 and 2 before asking):
//!
//! 1. A DECLARED tenancy (the `tenancy` parameter): `('group', G)` or, the
//!    explicit request to publish, `('public', G)`. The caller must write `G`,
//!    checked live inside the write's transaction.
//! 2. A GROUP-PRIVATE container (a new generation of a group lineage, a step
//!    added to a group plan) keeps its group (ruling R-98); the caller must
//!    write it. A declared public tenancy there is refused: it would publish
//!    the lineage.
//! 3. A PUBLIC container (a new generation of a public lineage, a step added
//!    to a public plan) stays public: in the container's own owner group when
//!    the caller writes it, else in the caller's own group (step 4), with
//!    the parent link (`parent_id`, the `variant_of` edge) kept by the plan walk.
//! 4. Otherwise what a CLAIM the caller submits without naming a visibility
//!    gets, asked of the same resolver
//!    (`ClaimRepository::resolve_visibility_choice` with
//!    `VisibilityChoice::Default`; `docs/tenancy/claim-visibility-controls.md`
//!    section 3.2): a private default first, then the caller's default team,
//!    its live human's default team, its only writable team, else private. A
//!    team is `('group', team)`; private is `('group', home)`, `home` being the
//!    owner group of the caller's own default declaration
//!    (`ClaimRepository::default_decl_for_author`: its personal group, or its
//!    operator's for an operated agent), whose refusals stand (`OPL01` for an
//!    unbound author, `OPL02` for an operated agent its operator does not let
//!    write there).
//!
//! ONE DIFFERENCE from a claim: a team the caller writes only through its live
//! human (the claims path's `TeamWriteGrant`) is not used. Every later write to
//! a plan (a step, a new generation) needs the caller's OWN live membership of
//! the plan's group, so a plan there could not be edited by its author. It
//! lands private instead, and says why. The same holds for a team the session
//! stamp does not write (a membership granted during the request).
//!
//! Whenever step 4 lands an undeclared new workflow in private,
//! [`CallerOwner::note`] says so and why; every entry point returns it. The
//! row, its claims and its edges take the one answer, so a plan is never split
//! between a team and a personal group by its defaults.
//!
//! An undeclared new workflow is therefore readable only by its owner group
//! (the team, or the person): public only when the caller asks for it.

use uuid::Uuid;

use crate::error::IngestExecutorError;

/// Which step of the order decided a [`CallerOwner`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerSource {
    /// The existing public workflow or lineage's own owner group.
    Container,
    /// The team the caller's writes default to.
    Team,
    /// The caller's home group (personal, or its operator's).
    Default,
}

/// The tenancy the rows of a caller-authored workflow write take.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerOwner {
    pub decl: epigraph_core::TenancyDecl,
    pub source: OwnerSource,
    /// Set exactly when nothing was declared and the write fell back to
    /// private: what happened and why, for the response.
    pub note: Option<String>,
}

/// Whether `caller` writes `group` NOW, on `conn` (the write's own
/// transaction): a live writer/admin membership through the live-membership
/// definer (direct or role-derived), AND the session stamp writes it (the
/// question every row's `WITH CHECK` asks). The first catches a membership
/// revoked after the caller's viewer was resolved, which the stamp still
/// carries; the second a membership granted after it, which the stamp lacks.
///
/// # Errors
/// `IngestExecutorError::Repository` if either read fails.
pub async fn caller_writes_group_now(
    conn: &mut sqlx::PgConnection,
    caller: Uuid,
    group: Uuid,
) -> Result<bool, IngestExecutorError> {
    Ok(
        epigraph_db::GroupMembershipRepository::agent_writes_group_conn(&mut *conn, caller, group)
            .await?
            && epigraph_db::GroupMembershipRepository::session_can_write_group_conn(
                &mut *conn, group,
            )
            .await?,
    )
}

/// Resolve the tenancy of a caller-authored workflow write with no declared
/// tenancy and no group-private container (the module doc's steps 3 and 4).
/// `public_container` is the owner group of the PUBLIC workflow or lineage
/// the write extends, if any: the rows stay public. With none they are
/// private to the caller's own owner group. Runs on the write's own
/// transaction, stamped from the caller.
///
/// # Errors
/// Whatever `default_decl_for_author` refuses (`OPL01` / `OPL02`, as
/// `Repository`); `Repository` for a failed read.
pub async fn resolve_caller_owner(
    conn: &mut sqlx::PgConnection,
    caller: Uuid,
    public_container: Option<Uuid>,
) -> Result<CallerOwner, IngestExecutorError> {
    if let Some(group) = public_container {
        if caller_writes_group_now(&mut *conn, caller, group).await? {
            return Ok(CallerOwner {
                decl: epigraph_core::TenancyDecl::public(group),
                source: OwnerSource::Container,
                note: None,
            });
        }
    }
    let (group, source, why) = match callers_default(&mut *conn, caller).await? {
        CallerDefault::Team(team) => (Some(team), OwnerSource::Team, None),
        CallerDefault::Home(why) => (
            epigraph_db::ClaimRepository::default_decl_for_author(&mut *conn, caller)
                .await?
                .owner_group_bind(),
            OwnerSource::Default,
            Some(why),
        ),
    };
    let group = group.ok_or_else(|| epigraph_db::DbError::InvalidData {
        reason: "default_decl_for_author returned an inherited declaration".to_string(),
    })?;
    Ok(if public_container.is_some() {
        // A public container keeps its visibility wherever it lands.
        CallerOwner {
            decl: epigraph_core::TenancyDecl::public(group),
            source,
            note: None,
        }
    } else {
        CallerOwner {
            decl: epigraph_core::TenancyDecl::group(group),
            source,
            note: why.map(|why| private_note(&why)),
        }
    })
}

/// Where the caller's undeclared writes go, before its home group is asked for.
enum CallerDefault {
    Team(Uuid),
    /// Its home group, and why no team was used.
    Home(String),
}

/// The claims resolver's answer for `caller`, less a team the caller could not
/// go on writing the plan in (the module doc's one difference).
async fn callers_default(
    conn: &mut sqlx::PgConnection,
    caller: Uuid,
) -> Result<CallerDefault, IngestExecutorError> {
    use epigraph_db::ChoiceResolution;
    let resolved = epigraph_db::ClaimRepository::resolve_visibility_choice(
        &mut *conn,
        caller,
        epigraph_core::VisibilityChoice::Default,
    )
    .await?;
    Ok(match resolved {
        ChoiceResolution::Team {
            group,
            grant: Some(_),
        } => CallerDefault::Home(format!(
            "your default team {group} is one you write only through your operator, where you \
             could not edit the workflow afterwards"
        )),
        ChoiceResolution::Team { group, grant: None } => {
            if epigraph_db::GroupMembershipRepository::session_can_write_group_conn(
                &mut *conn, group,
            )
            .await?
            {
                CallerDefault::Team(group)
            } else {
                CallerDefault::Home(format!(
                    "this session does not write your default team {group} yet (retry the call)"
                ))
            }
        }
        ChoiceResolution::Home { fallback, .. } => CallerDefault::Home(
            fallback.map_or_else(|| "none was resolved".to_string(), |why| why.to_string()),
        ),
    })
}

/// The response note of an undeclared workflow that landed private. It names
/// `tenancy` as the choice before the ingest, and `share_claims_with_team`
/// with the workflow id as the way to move the row and its plan afterwards.
fn private_note(why: &str) -> String {
    format!(
        "no tenancy was declared and {why}, so this workflow (its row, steps and edges) is \
         PRIVATE (readable only by your home group). To choose, declare `tenancy` with a group \
         you write, or set a default team you write yourself (set_default_group), before you \
         ingest a workflow; to move this one with its whole plan later, call \
         share_claims_with_team with its workflow_id"
    )
}
