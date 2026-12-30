//! Caller-facing claim visibility: **team** (the default), **private** and
//! **public** at write time, and the two audited acts that change a claim's
//! visibility later (publish a team claim; move a private claim into a team).
//!
//! Spec and owner decisions D-V1..D-V5: `docs/tenancy/claim-visibility-controls.md`.
//! Database half: migration 206 (`epigraph_writable_teams`,
//! `epigraph_default_group`, `epigraph_set_default_group`,
//! `epigraph_publicize_claims`, `epigraph_share_claims_with_team`) and
//! migration 209 (`agents.default_private`, `epigraph_default_private`,
//! `epigraph_set_agent_default_group`: a private default, and an operator
//! setting the default of an agent it operates).
//!
//! # Where this sits relative to `default_decl_for_author`
//!
//! [`ClaimRepository::resolve_write_decl`] calls
//! [`ClaimRepository::default_decl_for_author`] FIRST, so every refusal that
//! function makes (`OPL01` unbound author, `OPL02` revoked operator scope,
//! `RVK01` revoked personal membership) fires first, in the same order, for
//! every visibility. The home group it returns is the owner of a `private` or
//! `public` claim. A `team` claim is owned by the team instead.
//!
//! `default_decl_for_author` keeps its own callers. The system-agent and
//! registry writers that never grew a visibility parameter still land public
//! (spec §3.5).

use epigraph_core::{TenancyDecl, Visibility, VisibilityChoice};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::errors::{DbError, RefusalKind};
use crate::repos::ClaimRepository;
use crate::visibility::Viewer;

/// Proof that `agent` may write a claim into team `group` ONLY through its
/// live human (owner decision D-V3: an operated agent writes where its human
/// writes).
///
/// Minted only by [`ClaimRepository::resolve_write_decl`], from
/// `epigraph_writable_teams` answering `via = 'operator'`. Its fields are
/// crate-private, so no caller can build one for a group it picked itself. The
/// one thing it unlocks is [`crate::Viewer::with_team_write_grant`]: the
/// author-stamped transaction then carries the team in its writable set, so
/// 077's `WITH CHECK` admits the same write the claims trigger's writer scope
/// (`epigraph_require_writer_scope`) already admits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamWriteGrant {
    pub(crate) agent: Uuid,
    pub(crate) group: Uuid,
}

impl TeamWriteGrant {
    /// The agent the grant is for.
    #[must_use]
    pub const fn agent(&self) -> Uuid {
        self.agent
    }

    /// The team it may write.
    #[must_use]
    pub const fn group(&self) -> Uuid {
        self.group
    }
}

/// Why a write that named no visibility fell back to the author's home group,
/// PRIVATE. Typed, so each record type words its own note (a claim can be
/// shared afterwards; a workflow row cannot).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivateReason {
    /// The agent's own default is private (migration 209).
    OwnDefault,
    /// The default of the agent's live human is private.
    HumanDefault,
    /// The author may write no team.
    NoTeam,
    /// The author may write this many teams and no default team is set.
    NoDefaultTeam(usize),
}

impl std::fmt::Display for PrivateReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OwnDefault => f.write_str("this agent's own default is private"),
            Self::HumanDefault => f.write_str("the default of this agent's live human is private"),
            Self::NoTeam => f.write_str("you may write no team"),
            Self::NoDefaultTeam(n) => {
                write!(f, "you may write {n} teams and no default team is set")
            }
        }
    }
}

impl PrivateReason {
    /// The reason as a CLAIM write words it, with that surface's own remedy.
    fn for_claims(self) -> String {
        match self {
            Self::NoDefaultTeam(_) => {
                format!("{self} (set one with set_default_group, or pass group_id)")
            }
            _ => self.to_string(),
        }
    }
}

/// Whose a claim is, before the home group is known:
/// [`ClaimRepository::resolve_visibility_choice`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChoiceResolution {
    /// The author's home group owns it; `public` or private.
    Home {
        /// `true` for `public`, `false` for private.
        public: bool,
        /// Why, when a default write fell back to private (D-V1).
        fallback: Option<PrivateReason>,
    },
    /// A team owns it, group-visible.
    Team {
        /// The team.
        group: Uuid,
        /// `Some` when the author writes it only through its human (D-V3).
        grant: Option<TeamWriteGrant>,
    },
}

impl ChoiceResolution {
    /// The declaration, given the author's home group.
    #[must_use]
    pub const fn decl(&self, home: Uuid) -> TenancyDecl {
        match self {
            Self::Home { public: true, .. } => TenancyDecl::public(home),
            Self::Home { public: false, .. } => TenancyDecl::group(home),
            Self::Team { group, .. } => TenancyDecl::group(*group),
        }
    }

    /// `"public"`, `"private"` or `"team"`.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Home { public: true, .. } => "public",
            Self::Home { public: false, .. } => "private",
            Self::Team { .. } => "team",
        }
    }

    /// The team-write grant to stamp, if any.
    #[must_use]
    pub const fn grant(&self) -> Option<&TeamWriteGrant> {
        match self {
            Self::Team { grant, .. } => grant.as_ref(),
            Self::Home { .. } => None,
        }
    }

    /// The team, if it is one.
    #[must_use]
    pub const fn team(&self) -> Option<Uuid> {
        match self {
            Self::Team { group, .. } => Some(*group),
            Self::Home { .. } => None,
        }
    }

    /// D-V1's note, if any.
    #[must_use]
    pub fn note(&self) -> Option<String> {
        match self {
            Self::Home { fallback, .. } => fallback.map(|why| {
                format!(
                    "no visibility was named and {}, so this is PRIVATE (readable only by your \
                     home group). share_claims_with_team moves it into a team and \
                     publicize_claims publishes it",
                    why.for_claims()
                )
            }),
            Self::Team { .. } => None,
        }
    }
}

/// What a caller-facing write's [`VisibilityChoice`] resolved to.
#[derive(Debug, Clone)]
pub struct ResolvedWriteDecl {
    /// The declaration to write the claim with.
    pub decl: TenancyDecl,
    /// The author's home group (personal, or its operator's).
    pub home_group: Uuid,
    /// `"team"`, `"private"` or `"public"`.
    pub resolved: &'static str,
    /// `Some` when the author writes the team only through its human (D-V3).
    pub operator_grant: Option<TeamWriteGrant>,
    /// Set when the caller should know how the default was resolved (D-V1).
    pub note: Option<String>,
}

/// The tenancy a write actually landed in, for the response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteTenancyReport {
    /// `"team"`, `"private"` or `"public"`.
    pub visibility: &'static str,
    /// The stored owner group.
    pub owner_group_id: Uuid,
    /// D-V1's resolution note, or D-V4's "existing claim, not re-scoped" note.
    pub note: Option<String>,
}

/// One claim's outcome from [`ClaimRepository::publicize_conn`] or
/// [`ClaimRepository::share_with_team_conn`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisibilityActOutcome {
    /// The claim.
    pub claim_id: Uuid,
    /// `publicized` / `already_public`, or `shared`.
    pub outcome: String,
    /// `None` for a claim the call named. For a saved revision that a share
    /// takes along (migration 456), the claim it is a revision of: a named
    /// one, or another revision.
    pub revision_of: Option<Uuid>,
}

/// What a widening act did with one author record of the claims it moved and
/// of the documents that moved with them (migration 476), from
/// [`ClaimRepository::author_outcomes_conn`]; or what a take-back did with a
/// record such an act had opened (migration 516), from
/// [`ClaimRepository::narrowed_author_outcomes_conn`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AuthorOutcome {
    /// The author record.
    pub agent_id: Uuid,
    /// `widened`: its name is now readable to the new audience. `merged`: it
    /// had the same ORCID as `other_agent_id`, which its papers and claims now
    /// name. `hidden` (a take-back): back in its group, its name no longer
    /// readable to the audience the claims left. `kept`: left as it was, for
    /// the reason in `why`.
    pub outcome: String,
    /// Why it was kept: `principal`, `organisation`, `conflicting_orcid`,
    /// `author_replacement`, `narrower_reference`, `name_match`,
    /// `kept_distinct`, `identity_held` or `declared_edge`; on a take-back
    /// `still_named` (something else names it to that audience; no more is
    /// said, for it may be another group's private matter) or `principal`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    /// The other author record concerned, when the caller may read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other_agent_id: Option<Uuid>,
    /// The name of a `widened` record, which the new audience can now read; on
    /// a take-back, the name of every record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// The edges of this record that somebody can read after the act and could
    /// not before, as far as the caller may read them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edges_opened: Vec<Uuid>,
    /// The merge moved this record's link to a person (371) to
    /// `other_agent_id`; said only to a caller that person is named to.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub identity_link_moved: bool,
}

/// What a take-back did with one document that an act had opened with the
/// claims (migration 570), from
/// [`ClaimRepository::narrowed_document_outcomes_conn`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DocumentOutcome {
    /// The document's row in `papers`.
    pub paper_id: Uuid,
    /// `returned`: back in its group with the claims. `kept`: left as it was,
    /// for the reason in `why`.
    pub outcome: String,
    /// Why it was kept: `still_referenced` (something outside the group relies
    /// on it: another public claim, a link or an ingest of somebody else; no
    /// more is said, for it may be another group's private matter) or
    /// `newer_copy` (the group has stored the same document again since).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

impl VisibilityActOutcome {
    /// The user-facing reason for a refused outcome (`refused_*`), as the
    /// act's refusal message words it; `None` for an outcome the act accepts
    /// (`publicize`, `already_public`, `share`, and their done forms) and for
    /// `not_found`.
    #[must_use]
    pub fn refusal_text(&self) -> Option<&'static str> {
        self.outcome
            .starts_with("refused")
            .then(|| refusal_text(&self.outcome))
    }
}

/// Where [`ClaimRepository::narrow_conn`] takes a claim (migration 396).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NarrowTo {
    /// Leave public: `('group', owner)`, keeping the owner group. The inverse
    /// of `publicize_claims`.
    Group,
    /// Leave a team: `('group', home)`, the caller's home group. The inverse
    /// of `share_claims_with_team`.
    Private,
}

impl NarrowTo {
    /// `group` or `private`, as the request and the definer spell it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Group => "group",
            Self::Private => "private",
        }
    }

    /// `group` or `private` (trimmed, case-insensitive).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "group" => Some(Self::Group),
            "private" => Some(Self::Private),
            _ => None,
        }
    }
}

/// Whether [`ClaimRepository::narrow_conn`] acts, or rehearses (migration 516).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NarrowRun<'a> {
    /// The act, with the reason its audit event records.
    Act { reason: &'a str },
    /// A rehearsal: it takes no table lock, and the caller rolls it back. The
    /// database refuses to commit one that concerned an author.
    Rehearsal,
}

impl<'a> NarrowRun<'a> {
    /// What a request asks for. An act needs its `reason`; a rehearsal has
    /// none, and one that carries a reason is refused: every server from before
    /// the rehearsal existed requires `reason`, so such a server refuses the
    /// request instead of ignoring `dry_run` and acting.
    ///
    /// # Errors
    /// What is wrong with the request, to be said about its `reason`.
    pub const fn requested(reason: Option<&'a str>, dry_run: bool) -> Result<Self, &'static str> {
        match (reason, dry_run) {
            (Some(reason), false) => Ok(Self::Act { reason }),
            (None, true) => Ok(Self::Rehearsal),
            (Some(_), true) => Err(
                "a dry run takes no reason: leave it out. (So that a server \
                                    that does not know dry_run refuses the call and does not act.)",
            ),
            (None, false) => Err("required: why these claims are narrowed. (dry_run: true \
                                  rehearses without one.)"),
        }
    }

    /// The reason the definers write into the act's audit events. They refuse
    /// an empty one, so a rehearsal, whose events are rolled back, has a word
    /// of its own.
    #[must_use]
    pub const fn audited_reason(self) -> &'a str {
        match self {
            Self::Act { reason } => reason,
            Self::Rehearsal => "rehearsal",
        }
    }
}

/// One claim's outcome from [`ClaimRepository::narrow_conn`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrowOutcome {
    /// The claim.
    pub claim_id: Uuid,
    /// `narrowed`.
    pub outcome: String,
    /// Readers the act removed (migration 396, `readers_losing`).
    pub readers_losing: Option<i64>,
    /// Why the app was allowed to narrow: `no_reader_loses`, `undo_window`
    /// or, for a shared claim no reader loses, `undo_no_reader_loses`.
    pub admitted_by: Option<String>,
}

impl NarrowOutcome {
    /// Whether this narrowing took back a share or a publicize (migration
    /// 455, section 6). Anything but `no_reader_loses` counts, so an answer
    /// this build does not know is held to the stricter rule.
    #[must_use]
    pub fn is_undo(&self) -> bool {
        self.admitted_by.as_deref() != Some("no_reader_loses")
    }
}

/// The refusal the act named `act` (`publicize_claims` /
/// `share_claims_with_team`) answers for this classification, worded and
/// kinded exactly as the act's own (`not_found` first, as a missing claim);
/// `None` when every outcome is one the act accepts. For a caller that
/// classified with [`ClaimRepository::preview_publicize_conn`] or
/// [`ClaimRepository::preview_share_with_team_conn`] and refuses on the
/// definer's word without calling the act.
#[must_use]
pub fn preview_refusal(act: &str, outcomes: &[VisibilityActOutcome]) -> Option<DbError> {
    outcomes_or_refusal(
        act,
        outcomes
            .iter()
            .map(|o| (o.claim_id, o.outcome.clone(), o.revision_of))
            .collect(),
        &["publicize", "already_public", "share"],
    )
    .err()
}

/// The most claim ids one preview call hands a definer: the definers' own
/// cap (500) less the one sentinel id the preview adds.
const PREVIEW_CHUNK: usize = 499;

/// What [`ClaimRepository::set_agent_default_conn`] sets an agent's default to
/// (migration 209).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultGroupSetting {
    /// A team the agent may write (its own writer/admin membership or its live
    /// human's), checked when it is set and again at every write.
    Team(Uuid),
    /// Private: a write that names no visibility lands in the agent's home
    /// group, ahead of its human's default team and of the single-team
    /// fallback.
    Private,
    /// Neither: the agent inherits its live human's default again.
    Clear,
}

impl DefaultGroupSetting {
    /// The team, if it is one.
    #[must_use]
    pub const fn group(self) -> Option<Uuid> {
        match self {
            Self::Team(g) => Some(g),
            Self::Private | Self::Clear => None,
        }
    }

    /// `true` for [`Self::Private`].
    #[must_use]
    pub const fn private(self) -> bool {
        matches!(self, Self::Private)
    }
}

/// The user-facing word for a stored `(visibility, owner)` pair.
fn label_of(visibility: Visibility, owner: Uuid, home: Uuid) -> &'static str {
    match visibility {
        Visibility::Public => "public",
        Visibility::Group if owner == home => "private",
        Visibility::Group => "team",
    }
}

/// Map a migration-206/209 refusal (`VIS01`..`VIS06`) to a designed refusal
/// of the kind the refusal-code registry gives it, and anything else to the
/// ordinary conversion, a deadlock as [`deadlock_as_retry`] answers it.
pub(super) fn map_vis_error(e: sqlx::Error) -> DbError {
    deadlock_as_retry(DbError::from_definer(e, crate::refusal_codes::Family::Vis))
}

/// A visibility act PostgreSQL aborted to break a deadlock (`40P01`), as the
/// state refusal it is for the caller: another change held the claims, nothing
/// of this one was kept, and the same call may be made again. Any other error
/// is returned as it came.
#[must_use]
pub fn deadlock_as_retry(e: DbError) -> DbError {
    let deadlock = e
        .unclassified_database_error()
        .and_then(|d| d.code().map(|c| c == "40P01"))
        .unwrap_or(false);
    if deadlock {
        deadlock_refusal()
    } else {
        e
    }
}

/// The refusal of [`deadlock_as_retry`].
#[must_use]
pub fn deadlock_refusal() -> DbError {
    crate::errors::lock_conflict_refusal()
}

/// Whether a widening act's refusal is about the claim's STATE (a conflict the
/// caller, a reviewer or an unseal can resolve), not about who is asking.
fn is_state_refusal(outcome: &str) -> bool {
    matches!(
        outcome,
        "refused_not_private"
            | "refused_sealed"
            | "refused_sealed_version"
            | "refused_sealed_evidence"
            | "refused_sealed_edge"
            | "refused_rejected"
            | "refused_not_committed"
            | "refused_lineage_elsewhere"
    )
}

/// The refusal for one act's classification, or the outcomes when every claim
/// was acted on. `not_found` wins over every refusal and is answered as a
/// missing claim (an unreadable claim must not read as "exists, forbidden").
fn outcomes_or_refusal(
    act: &str,
    rows: Vec<(Uuid, String, Option<Uuid>)>,
    ok: &[&str],
) -> Result<Vec<VisibilityActOutcome>, DbError> {
    if let Some((id, ..)) = rows.iter().find(|(_, o, _)| o == "not_found") {
        return Err(DbError::NotFound {
            entity: "claim".to_string(),
            id: *id,
        });
    }
    let refused: Vec<&(Uuid, String, Option<Uuid>)> = rows
        .iter()
        .filter(|(_, o, _)| !ok.contains(&o.as_str()))
        .collect();
    if !refused.is_empty() {
        let state_only = refused.iter().all(|(_, o, _)| is_state_refusal(o));
        let detail = refused
            .iter()
            .map(|(id, o, of)| match of {
                None => format!("{id}: {}", refusal_text(o)),
                Some(of) => format!("{id} (a saved revision of {of}): {}", refusal_text(o)),
            })
            .collect::<Vec<_>>()
            .join("; ");
        return Err(DbError::Refused {
            kind: if state_only {
                RefusalKind::State
            } else {
                RefusalKind::Authority
            },
            message: format!("{act}: refused, and nothing was changed ({detail})"),
        });
    }
    Ok(rows
        .into_iter()
        .map(|(claim_id, outcome, revision_of)| VisibilityActOutcome {
            claim_id,
            outcome,
            revision_of,
        })
        .collect())
}

/// The report an act left in the transaction setting `setting`, in the act's
/// order; empty when it left none.
async fn act_report<T: serde::de::DeserializeOwned>(
    conn: &mut PgConnection,
    setting: &str,
) -> Result<Vec<T>, DbError> {
    let report: Option<String> =
        sqlx::query_scalar("SELECT NULLIF(pg_catalog.current_setting($1, true), '')")
            .bind(setting)
            .fetch_one(&mut *conn)
            .await?;
    report.map_or_else(
        || Ok(Vec::new()),
        |report| {
            serde_json::from_str(&report).map_err(|e| DbError::InvalidData {
                reason: format!("{setting}: {e}"),
            })
        },
    )
}

/// An author report ([`act_report`]). The names of the records that `named` picks are read on the
/// caller's own session, so one it may not read is left out.
async fn author_report(
    conn: &mut PgConnection,
    setting: &str,
    named: fn(&AuthorOutcome) -> bool,
) -> Result<Vec<AuthorOutcome>, DbError> {
    let mut authors: Vec<AuthorOutcome> = act_report(&mut *conn, setting).await?;
    let ids: Vec<Uuid> = authors
        .iter()
        .filter(|a| named(a))
        .map(|a| a.agent_id)
        .collect();
    if !ids.is_empty() {
        let names: std::collections::HashMap<Uuid, Option<String>> =
            sqlx::query_as::<_, (Uuid, Option<String>)>(
                "SELECT id, display_name FROM agents WHERE id = ANY($1)",
            )
            .bind(&ids)
            .fetch_all(&mut *conn)
            .await?
            .into_iter()
            .collect();
        for a in &mut authors {
            a.display_name = names.get(&a.agent_id).cloned().flatten();
        }
    }
    Ok(authors)
}

/// The refusal for a narrowing's classification, or its outcomes when every
/// claim was narrowed. As [`outcomes_or_refusal`]: `not_found` first, as a
/// missing claim; then every refused claim with its reason, and the readers
/// it would remove where the definer counted them. A claim that could go but
/// for the others is not listed.
fn narrow_outcomes_or_refusal(
    rows: Vec<(Uuid, String, Option<i64>, Option<String>)>,
) -> Result<Vec<NarrowOutcome>, DbError> {
    if let Some((id, ..)) = rows.iter().find(|(_, o, ..)| o == "not_found") {
        return Err(DbError::NotFound {
            entity: "claim".to_string(),
            id: *id,
        });
    }
    let refused: Vec<&(Uuid, String, Option<i64>, Option<String>)> =
        rows.iter().filter(|(_, o, ..)| o != "narrowed").collect();
    if !refused.is_empty() {
        let state_only = refused.iter().all(|(_, o, ..)| {
            matches!(
                o.as_str(),
                "refused_not_narrowable"
                    | "refused_sealed"
                    | "refused_sealed_version"
                    | "refused_sealed_evidence"
                    | "refused_sealed_edge"
                    | "refused_no_home"
            )
        });
        // `narrow` is a claim that could go: it stays because the act takes
        // all or nothing, and it is not a reason.
        let detail = refused
            .iter()
            .filter(|(_, o, ..)| o != "narrow")
            .map(|(id, o, losing, _)| match losing {
                Some(n) if *n > 0 && o != "refused_undo_not_human" => {
                    format!("{id}: {} ({n} reader(s) would lose it)", refusal_text(o))
                }
                _ => format!("{id}: {}", refusal_text(o)),
            })
            .collect::<Vec<_>>()
            .join("; ");
        return Err(DbError::Refused {
            kind: if state_only {
                RefusalKind::State
            } else {
                RefusalKind::Authority
            },
            message: format!("narrow_claims: refused, and nothing was changed ({detail})"),
        });
    }
    Ok(rows
        .into_iter()
        .map(
            |(claim_id, outcome, readers_losing, admitted_by)| NarrowOutcome {
                claim_id,
                outcome,
                readers_losing,
                admitted_by,
            },
        )
        .collect())
}

/// [`ClaimRepository::preview_publicize_conn`] (`share_into` `None`) or
/// [`ClaimRepository::preview_share_with_team_conn`].
async fn preview_conn(
    conn: &mut PgConnection,
    claim_ids: &[Uuid],
    share_into: Option<(Uuid, bool)>,
) -> Result<Vec<VisibilityActOutcome>, DbError> {
    let mut ids: Vec<Uuid> = claim_ids.to_vec();
    ids.sort_unstable();
    ids.dedup();
    let mut out = Vec::with_capacity(ids.len());
    for chunk in ids.chunks(PREVIEW_CHUNK) {
        let sentinel = loop {
            let s = Uuid::new_v4();
            if !chunk.contains(&s) {
                break s;
            }
        };
        let mut call: Vec<Uuid> = chunk.to_vec();
        call.push(sentinel);
        sqlx::query("SAVEPOINT epigraph_visibility_preview")
            .execute(&mut *conn)
            .await?;
        let rows = match share_into {
            None => {
                sqlx::query_as::<_, (Uuid, String, Option<Uuid>)>(
                    "SELECT claim_id, outcome, NULL::uuid \
                       FROM public.epigraph_publicize_claims($1, 'preview')",
                )
                .bind(&call)
                .fetch_all(&mut *conn)
                .await
            }
            Some((group, hull)) => {
                sqlx::query_as::<_, (Uuid, String, Option<Uuid>)>(
                    "SELECT claim_id, outcome, reached_from \
                       FROM public.epigraph_share_claims_with_team($1, $2, 'preview', $3)",
                )
                .bind(&call)
                .bind(group)
                .bind(hull)
                .fetch_all(&mut *conn)
                .await
            }
        };
        // Always back to before the call, whatever it answered or did.
        sqlx::query("ROLLBACK TO SAVEPOINT epigraph_visibility_preview")
            .execute(&mut *conn)
            .await?;
        sqlx::query("RELEASE SAVEPOINT epigraph_visibility_preview")
            .execute(&mut *conn)
            .await?;
        let rows = rows.map_err(map_vis_error)?;
        out.extend(rows.into_iter().filter(|(id, ..)| *id != sentinel).map(
            |(claim_id, outcome, revision_of)| VisibilityActOutcome {
                claim_id,
                outcome,
                revision_of,
            },
        ));
    }
    // One row per claim: a revision found from two chunks, or named in one
    // and found from another, is the named row if there is one.
    out.sort_by_key(|o| (o.claim_id, o.revision_of));
    out.dedup_by_key(|o| o.claim_id);
    Ok(out)
}

/// The refusal of `act` to a request that is not a person's own (spec ruling
/// R1): what a front end answers when its token check fails, before the
/// database is asked. The same words as the definer's `refused_not_human`.
#[must_use]
pub fn not_a_persons_request(act: &str) -> DbError {
    DbError::Refused {
        kind: RefusalKind::Authority,
        message: format!(
            "{act}: refused, and nothing was changed: {}",
            refusal_text("refused_not_human")
        ),
    }
}

/// The refusal of a narrowing that takes back a share or a publicize, on a
/// request that is not the person's own: `None` when no outcome is such an
/// undo ([`NarrowOutcome::is_undo`]). The same words as the definer's
/// `refused_undo_not_human`; the caller drops the act's transaction.
#[must_use]
pub fn undo_needs_own_sign_in(outcomes: &[NarrowOutcome]) -> Option<DbError> {
    let undone: Vec<String> = outcomes
        .iter()
        .filter(|o| o.is_undo())
        .map(|o| format!("{}: {}", o.claim_id, refusal_text("refused_undo_not_human")))
        .collect();
    (!undone.is_empty()).then(|| DbError::Refused {
        kind: RefusalKind::Authority,
        message: format!(
            "narrow_claims: refused, and nothing was changed ({})",
            undone.join("; ")
        ),
    })
}

pub(super) fn refusal_text(outcome: &str) -> &'static str {
    match outcome {
        "refused_not_admin" => {
            "only a live admin of the claim's owning group may publish it (owner decision D-V2)"
        }
        "refused_sealed" => "the claim is sealed (encrypted); unseal it first",
        // Migration 455: sealed rows the claim would carry with it.
        "refused_sealed_version" => {
            "a saved version of the claim is sealed (encrypted) for the group that owns it now; \
             unseal it first"
        }
        "refused_sealed_evidence" => {
            "evidence on the claim is sealed (encrypted) for the group that owns it now; unseal \
             it first"
        }
        "refused_sealed_edge" => {
            "an edge on the claim or its evidence is sealed (encrypted) for the group that owns \
             it now; unseal it first"
        }
        // Migration 456.
        "refused_lineage_elsewhere" => {
            "a saved revision of the claim is in another group, and the target team could not \
             open it; move that revision too, or share without revisions (hull: false)"
        }
        "refused_rejected" => {
            "the claim is a rejected proposal; a rejected proposal is neither shared nor published"
        }
        "refused_not_committed" => {
            "the claim is a proposal nobody has accepted yet; accept it before publishing (it may \
             be shared with a team for review)"
        }
        "refused_share_readers_losing" => {
            "SHR11 narrowing: maintenance only: someone else who reads your private group does \
             not read the target team and would lose the claim; add them to the team or remove \
             them from your group, or an operator moves it (epigraph-operator regroup-claims)"
        }
        "refused_not_private" => {
            "the claim is not private to your home group (it is public, or already a team's)"
        }
        // Migration 430: control of a private claim follows its owner group.
        "refused_not_writer" => {
            "you are not a live writer or admin of the group this claim is private to (writing \
             the claim does not count: its owner group's writers control it)"
        }
        // Below migration 430 the author arm; since 455 a registered person
        // whose home group is another person's (an operator link they carry).
        "refused_not_author" => {
            "you did not write this claim, and the group it is private to is not yours alone to \
             share from"
        }
        "refused_not_team_writer" => {
            "the target is not a team you may write (your own live writer or admin membership)"
        }
        // Spec ruling R1 (migrations 242 and 455).
        "refused_not_human" => {
            "only a registered person, signed in as themselves, moves existing work out of its \
             group; an agent, a delegated run or a local stdio session does not, whatever \
             memberships it holds; a person makes this call"
        }
        _ => narrow_refusal_text(outcome),
    }
}

/// The refusals only `epigraph_narrow_claims` (migration 396) answers.
fn narrow_refusal_text(outcome: &str) -> &'static str {
    match outcome {
        "refused_not_person" => {
            "only a person narrows claims from the app: an operated agent or a service does not; the \
             person makes this call"
        }
        "refused_not_own" => {
            "the claim is not yours: neither you nor an agent you operate wrote it, and its audience \
             does not come from a share or publicize of yours inside the undo window"
        }
        // Migration 455, section 6.
        "refused_undo_not_human" => {
            "taking back a share or a publicize asks for the same person as the act itself: a \
             registered person, signed in as themselves, not an agent client's token, a delegated \
             run or a local stdio session. Sign in as yourself and call narrow_claims again; if \
             you are not registered, ask an operator to register you (epigraph-operator \
             register-human-operator) or to narrow the claim (epigraph-operator restrict-claims \
             or regroup-claims)"
        }
        "refused_no_home" => "you have no home group to take the claim private into",
        "refused_not_narrowable" => {
            "the claim is not in the state this narrowing leaves: `group` takes a PUBLIC claim \
             back to its group, `private` takes a TEAM claim back to your home group (narrow a \
             public claim to `group` first)"
        }
        "refused_not_member" => {
            "you are not a live member of the group that owns the claim, so it would leave your \
             own reach; an operator narrows it"
        }
        "refused_readers_losing" => {
            "SHR11 narrowing: maintenance only: the act would remove current readers and it is \
             not inside the undo window of your own publicize or share of this claim; an \
             operator narrows it (epigraph-operator restrict-claims or regroup-claims)"
        }
        "refused_built_on" => {
            "SHR13 built on: maintenance only: since your publicize or share, someone outside \
             the audience the claim would narrow to has built on it (a BBA, challenge, edge or \
             writer-owned row); an operator narrows it"
        }
        _ => "refused",
    }
}

impl ClaimRepository {
    /// The TEAM groups `agent` may write a claim into, with `"own"` (its own
    /// writer/admin membership) or `"operator"` (its live human writes it,
    /// owner decision D-V3). Read through migration 206's definer on `conn`
    /// AS IT IS STAMPED: since migration 346 the definer answers only when
    /// `agent` is the session principal, when the principal is the live human
    /// operator holding a live (not retired) operator link to `agent`, or on
    /// a maintenance or superuser session. Asked about anyone else, it
    /// answers no team (fail-closed). The set-default routes call it on the
    /// transaction stamped as their caller, which is the agent itself or its
    /// operator. A write resolving its own author's teams goes through
    /// [`Self::resolve_visibility_choice`], which stamps the author.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails or migration 206 is absent.
    pub async fn writable_teams(
        conn: &mut PgConnection,
        agent: Uuid,
    ) -> Result<Vec<(Uuid, String)>, DbError> {
        Ok(sqlx::query_as::<_, (Uuid, String)>(
            "SELECT group_id, via FROM public.epigraph_writable_teams($1)",
        )
        .bind(agent)
        .fetch_all(&mut *conn)
        .await?)
    }

    /// [`Self::writable_teams`] for `agent` asked as ITS OWN principal: the
    /// author of the write being resolved.
    ///
    /// Since migration 346 the definer answers only for the session principal
    /// (or that agent's live operator). The visibility resolution runs on an
    /// unstamped pool connection before the write's stamped transaction
    /// exists (the team it picks must be stamped into that transaction), so
    /// this stamps `agent` as `epigraph.principal_id` for the one read.
    ///
    /// The stamp is scoped by a transaction of its own that is always rolled
    /// back: on a connection outside a transaction that is a `BEGIN` /
    /// `ROLLBACK` around the read, and on one already inside a transaction
    /// (sqlx then issues a `SAVEPOINT`) the rollback to the savepoint restores
    /// the caller's own stamp. So the connection's principal after the call is
    /// what it was before, in both shapes. Against a database below 346 the
    /// stamp changes nothing.
    ///
    /// As with 236's `list_live_for_agent`, the stamp is a transport, not an
    /// authority (a holder of the application DSN can set it): what 346
    /// removes is the ambient answer for an agent the caller did not stamp.
    /// The callers pass the author of the write they are resolving.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails or migration 206 is absent.
    async fn writable_teams_as_self(
        conn: &mut PgConnection,
        agent: Uuid,
    ) -> Result<Vec<(Uuid, String)>, DbError> {
        use sqlx::Connection;
        let mut scope = conn.begin().await?;
        let teams = sqlx::query_as::<_, (Uuid, String)>(
            "SELECT t.group_id, t.via \
               FROM (SELECT set_config('epigraph.principal_id', $1::text, true)::uuid \
                            AS principal) s \
              CROSS JOIN LATERAL public.epigraph_writable_teams(s.principal) t \
              ORDER BY t.group_id",
        )
        .bind(agent)
        .fetch_all(&mut *scope)
        .await?;
        scope.rollback().await?;
        Ok(teams)
    }

    /// `agents.default_group_id` of `agent`, else of its live human. Not
    /// validated: [`Self::resolve_write_decl`] uses it only while it is still
    /// one of [`Self::writable_teams`].
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails or migration 206 is absent.
    pub async fn default_group_of(
        conn: &mut PgConnection,
        agent: Uuid,
    ) -> Result<Option<Uuid>, DbError> {
        Ok(
            sqlx::query_scalar::<_, Option<Uuid>>("SELECT public.epigraph_default_group($1)")
                .bind(agent)
                .fetch_one(&mut *conn)
                .await?,
        )
    }

    /// `agents.default_group_id` of `agent`'s live human
    /// (`epigraph_human_of(agent, true)`), read through the same definer. For
    /// an agent with no live human it is `None`; for a human it is the human's
    /// own default, i.e. [`Self::default_group_of`]'s answer again. Not
    /// validated: [`Self::resolve_visibility_choice`] asks for it only when
    /// [`Self::default_group_of`] gave no writable team (the case that matters:
    /// the agent's own default is set but no longer writable, which hides the
    /// human's), and uses it only while it is one of [`Self::writable_teams`]
    /// (D-V1).
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails or migration 206 is absent.
    pub async fn human_default_group_of(
        conn: &mut PgConnection,
        agent: Uuid,
    ) -> Result<Option<Uuid>, DbError> {
        Ok(sqlx::query_scalar::<_, Option<Uuid>>(
            "SELECT public.epigraph_default_group(public.epigraph_human_of($1, true))",
        )
        .bind(agent)
        .fetch_one(&mut *conn)
        .await?)
    }

    /// `agents.default_private` of `agent` itself (migration 209's definer
    /// `epigraph_default_private`); `false` for an unknown agent.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails or migration 209 is absent.
    pub async fn default_private_of(conn: &mut PgConnection, agent: Uuid) -> Result<bool, DbError> {
        Ok(
            sqlx::query_scalar::<_, bool>("SELECT public.epigraph_default_private($1)")
                .bind(agent)
                .fetch_one(&mut *conn)
                .await?,
        )
    }

    /// `agents.default_private` of `agent`'s live human
    /// (`epigraph_human_of(agent, true)`); `false` with no live human. For a
    /// human it is its own flag again.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails or migration 209 is absent.
    pub async fn human_default_private_of(
        conn: &mut PgConnection,
        agent: Uuid,
    ) -> Result<bool, DbError> {
        Ok(sqlx::query_scalar::<_, bool>(
            "SELECT public.epigraph_default_private(public.epigraph_human_of($1, true))",
        )
        .bind(agent)
        .fetch_one(&mut *conn)
        .await?)
    }

    /// Whether row security lets this session insert a claim owned by `group`:
    /// `claims_tenancy`'s `WITH CHECK` (a group the stamp writes), or a session
    /// row security does not hold (a server on a superuser DSN, as in the
    /// quickstart). `None` stands for a group no session writes yet, that of an
    /// agent not registered yet. The claims trigger is not asked.
    ///
    /// # Errors
    /// `DbError::QueryFailed` on a read fault.
    pub async fn session_may_own_in(
        conn: &mut PgConnection,
        group: Option<Uuid>,
    ) -> Result<bool, DbError> {
        Ok(sqlx::query_scalar(
            "SELECT NOT pg_catalog.row_security_active('public.claims') \
                 OR public.epigraph_bypass() \
                 OR COALESCE($1 = ANY(public.epigraph_writable_groups()::uuid[]), false)",
        )
        .bind(group)
        .fetch_one(&mut *conn)
        .await?)
    }

    /// Resolve a caller-facing write's [`VisibilityChoice`] for `agent`.
    ///
    /// * `Public`: `('public', home)`, today's answer, byte for byte.
    /// * `Private`: `('group', home)`.
    /// * `Team(Some(g))`: `('group', g)` when `g` is one of
    ///   [`Self::writable_teams`]. Otherwise a refusal (`Authority`) that says a
    ///   reader membership does not admit writes, and does not say whether `g`
    ///   exists. `g == home` is refused (`Input`): that is `private`.
    /// * `Team(None)` / `Default`: owner decision D-V1. The agent's own default
    ///   team if it is still writable, else its live human's default team under
    ///   the same condition, else the only writable team. Otherwise `Default`
    ///   lands PRIVATE with a note, and an explicit `Team(None)` is refused,
    ///   because the caller asked for a team and no single team is implied.
    ///   Never public.
    /// * `Default` only (migration 209, operator ruling 2026-11-12): a PRIVATE
    ///   default comes first. The agent's own `default_private`, else, when the
    ///   agent has no usable default team of its own, its live human's. It
    ///   wins over the human's default team and over the single-team fallback.
    ///   An explicit `Team(None)` asked for a team and still resolves through
    ///   the team chain.
    ///
    /// Run it on any connection: every read is a definer.
    ///
    /// # Errors
    /// Every error of [`Self::default_decl_for_author`], first; then
    /// `DbError::Refused` as above; `DbError::QueryFailed` for read faults.
    pub async fn resolve_write_decl(
        conn: &mut PgConnection,
        agent: Uuid,
        choice: VisibilityChoice,
    ) -> Result<ResolvedWriteDecl, DbError> {
        let base = Self::default_decl_for_author(&mut *conn, agent).await?;
        let home = base
            .owner_group_bind()
            .ok_or_else(|| DbError::InvalidData {
                reason: "default_decl_for_author returned an inherited declaration".to_string(),
            })?;
        let resolution = Self::resolve_visibility_choice(&mut *conn, agent, choice).await?;
        Ok(ResolvedWriteDecl {
            decl: resolution.decl(home),
            home_group: home,
            resolved: resolution.label(),
            operator_grant: resolution.grant().cloned(),
            note: resolution.note(),
        })
    }

    /// The half of [`Self::resolve_write_decl`] that needs no home group: is
    /// the claim the home group's (`private` / `public`), or which team's?
    ///
    /// Pure definer reads (`epigraph_writable_teams`,
    /// `epigraph_default_group`). It never provisions a personal group, so a
    /// path that resolves its home group itself, read-only (the document
    /// ingest's `owner_decl`), can use it. The home group is never a team:
    /// personal groups are not of kind `team`/`community`, so naming one as
    /// `group_id` is refused like any group the author may not write.
    ///
    /// # Errors
    /// `DbError::Refused` as [`Self::resolve_write_decl`] documents;
    /// `DbError::QueryFailed` for read faults.
    pub async fn resolve_visibility_choice(
        conn: &mut PgConnection,
        agent: Uuid,
        choice: VisibilityChoice,
    ) -> Result<ChoiceResolution, DbError> {
        let team_of = |g: Uuid, via: &str| ChoiceResolution::Team {
            group: g,
            grant: (via == "operator").then_some(TeamWriteGrant { agent, group: g }),
        };
        match choice {
            VisibilityChoice::Public => Ok(ChoiceResolution::Home {
                public: true,
                fallback: None,
            }),
            VisibilityChoice::Private => Ok(ChoiceResolution::Home {
                public: false,
                fallback: None,
            }),
            VisibilityChoice::Team(Some(g)) => {
                let teams = Self::writable_teams_as_self(&mut *conn, agent).await?;
                match teams.iter().find(|(t, _)| *t == g) {
                    Some((_, via)) => Ok(team_of(g, via)),
                    None => Err(DbError::Refused {
                        kind: RefusalKind::Authority,
                        message: format!(
                            "group {g} is not a team you may write. A team write needs a live \
                             writer or admin membership of the group, yours or your human's (a \
                             reader membership does not admit writes); a personal group is \
                             never a team (pass visibility \"private\" for your own). Nothing \
                             was written"
                        ),
                    }),
                }
            }
            VisibilityChoice::Team(None) | VisibilityChoice::Default => {
                // 209: a PRIVATE default beats every team below it, the
                // single-team fallback included, but only for a write that
                // names no visibility. An explicit `team` asked for a team.
                let by_default = choice == VisibilityChoice::Default;
                if by_default && Self::default_private_of(&mut *conn, agent).await? {
                    return Ok(Self::private_by_default(PrivateReason::OwnDefault));
                }
                let teams = Self::writable_teams_as_self(&mut *conn, agent).await?;
                let writable =
                    |d: Option<Uuid>| d.and_then(|d| teams.iter().find(|(t, _)| *t == d));
                // D-V1's chain, each default checked on its own: the agent's
                // default (`epigraph_default_group` answers the human's when the
                // agent's is unset), and only when that one is set but no longer
                // writable, the human's. Coalescing the two before the check
                // would let a stale own default hide a valid human default.
                let mut picked = writable(Self::default_group_of(&mut *conn, agent).await?);
                if picked.is_none() {
                    // The agent has no usable default team of its own, so its
                    // live human's default decides, private included (209).
                    if by_default && Self::human_default_private_of(&mut *conn, agent).await? {
                        return Ok(Self::private_by_default(PrivateReason::HumanDefault));
                    }
                    picked = writable(Self::human_default_group_of(&mut *conn, agent).await?);
                }
                let picked = picked.or_else(|| (teams.len() == 1).then(|| &teams[0]));
                if let Some((g, via)) = picked {
                    return Ok(team_of(*g, via));
                }
                let why = if teams.is_empty() {
                    PrivateReason::NoTeam
                } else {
                    PrivateReason::NoDefaultTeam(teams.len())
                };
                if choice == VisibilityChoice::Team(None) {
                    return Err(DbError::Refused {
                        kind: RefusalKind::Input,
                        message: format!(
                            "visibility \"team\" without a group_id needs a default team, but \
                             {}. Nothing was written",
                            why.for_claims()
                        ),
                    });
                }
                Ok(Self::private_by_default(why))
            }
        }
    }

    /// A no-visibility write that `why` sent home, private.
    const fn private_by_default(why: PrivateReason) -> ChoiceResolution {
        ChoiceResolution::Home {
            public: false,
            fallback: Some(why),
        }
    }

    /// The tenancy claim `claim_id` actually has, read on `conn`'s own session,
    /// as the response reports it. When the write returned an EXISTING claim
    /// whose tenancy differs from the request, the note says so (owner decision
    /// D-V4: returned unchanged, never re-scoped, never forked).
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn write_tenancy_report(
        conn: &mut PgConnection,
        claim_id: Uuid,
        resolved: &ResolvedWriteDecl,
        was_created: bool,
    ) -> Result<WriteTenancyReport, DbError> {
        let requested = (
            resolved
                .decl
                .visibility_bind()
                .and_then(Visibility::from_db_str),
            resolved.decl.owner_group_bind(),
        );
        let stored = Self::tenancy_on_session_conn(&mut *conn, &[claim_id])
            .await?
            .into_iter()
            .next()
            .and_then(|(_, v, o)| Visibility::from_db_str(&v).map(|v| (v, o)));
        let Some((vis, owner)) = stored else {
            // Not readable on this session (should not happen for a row it just
            // wrote or returned): report what was asked.
            return Ok(WriteTenancyReport {
                visibility: resolved.resolved,
                owner_group_id: requested.1.unwrap_or(resolved.home_group),
                note: resolved.note.clone(),
            });
        };
        let label = label_of(vis, owner, resolved.home_group);
        let differs = (Some(vis), Some(owner)) != requested;
        let note = if !was_created && differs {
            let widen = match label {
                "public" => "",
                "private" => {
                    " share_claims_with_team moves it into a team; publicize_claims publishes it."
                }
                _ => " publicize_claims publishes it (team admins only).",
            };
            Some(format!(
                "this content already existed as your {label} claim (owner group {owner}); it \
                 was returned unchanged and was NOT re-scoped to the {} visibility you asked \
                 for. This call's evidence and trace were attached to it and carry its \
                 visibility.{widen}",
                resolved.resolved
            ))
        } else {
            resolved.note.clone()
        };
        Ok(WriteTenancyReport {
            visibility: label,
            owner_group_id: owner,
            note,
        })
    }

    /// Set `agent`'s default (a team, private, or clear) through migration
    /// 209's definer `epigraph_set_agent_default_group`, as the session
    /// principal on `conn` (which must be stamped). The definer admits the
    /// agent itself (`"self"`) or the registered live human operator holding a
    /// live, non-retired operator link to it (`"operator"`), checks a team
    /// against the AGENT's writable teams, and writes one
    /// `agent.default_group_set` audit row attributed to the caller. Returns
    /// how the caller was admitted.
    ///
    /// # Errors
    /// `DbError::Refused`: `Authority` without a principal (VIS01), for a team
    /// the agent may not write (VIS02), or for a caller that is neither the
    /// agent nor its live operator (VIS05); `State` if the row did not move
    /// (VIS06). Nothing is changed on any of them. `DbError::QueryFailed`
    /// otherwise.
    pub async fn set_agent_default_conn(
        conn: &mut PgConnection,
        agent: Uuid,
        setting: DefaultGroupSetting,
    ) -> Result<String, DbError> {
        sqlx::query_scalar::<_, String>(
            "SELECT public.epigraph_set_agent_default_group($1, $2, $3)",
        )
        .bind(agent)
        .bind(setting.group())
        .bind(setting.private())
        .fetch_one(&mut *conn)
        .await
        .map_err(map_vis_error)
    }

    /// Publish group-visible claims (group -> public), as the session principal
    /// on `conn` (which must be stamped). All or nothing. Only a live admin of
    /// each claim's owning group may (owner decision D-V2). Sealed claims are
    /// refused. Derived rows follow, except pinned evidence, and incident edges
    /// are re-met. One `claim.publicized` audit row is written (migration 206
    /// section 4).
    ///
    /// # Errors
    /// `DbError::NotFound` for a claim the session cannot read (or that does
    /// not exist); `DbError::Refused` (`Authority` for a non-admin, `State` for
    /// a sealed claim or for one that changed under the act after it was
    /// classified (`VIS04`; retry), `Input` for a bad request) with nothing
    /// changed;
    /// `DbError::QueryFailed` for faults.
    ///
    /// Call `epigraph_engine::visibility_act::publicize_claims` instead: this
    /// does not refold the moved claims' cached belief for their new audience.
    /// `tests/visibility_act_callers_ratchet.rs` fails on any other caller.
    pub async fn publicize_conn(
        conn: &mut PgConnection,
        claim_ids: &[Uuid],
        reason: &str,
    ) -> Result<Vec<VisibilityActOutcome>, DbError> {
        let rows = sqlx::query_as::<_, (Uuid, String, Option<Uuid>)>(
            "SELECT claim_id, outcome, NULL::uuid FROM public.epigraph_publicize_claims($1, $2)",
        )
        .bind(claim_ids)
        .bind(reason)
        .fetch_all(&mut *conn)
        .await
        .map_err(map_vis_error)?;
        outcomes_or_refusal("publicize_claims", rows, &["publicized", "already_public"])
    }

    /// Take the transaction's lock for a share that brings saved revisions
    /// along: one such share at a time per home group (migration 456). The
    /// share's definer takes the same lock, by the same key; a caller that
    /// locks claims before it calls the definer calls this first, so the
    /// group's lock always comes before any claim's.
    ///
    /// It locks the one group the definer acts from, resolved as the definer
    /// resolves it: the personal group of the session principal's operator, or
    /// the principal's own. A session that does not read that group, or has
    /// none, takes no lock; the definer then refuses the act. It decides
    /// nothing about authority.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the lock cannot be taken; a deadlock as
    /// [`deadlock_as_retry`] answers it.
    pub async fn lock_share_home_group_conn(conn: &mut PgConnection) -> Result<(), DbError> {
        sqlx::query(
            "SELECT pg_advisory_xact_lock(hashtextextended( \
                        'epigraph.share_hull:' || home.id::text, 0)) \
               FROM (SELECT COALESCE( \
                        (SELECT a.operator_group_id \
                           FROM public.epigraph_operator_actor(public.epigraph_principal_id()) a), \
                        (SELECT g.id FROM groups g \
                          WHERE g.did_key = 'did:epigraph:personal:' \
                                            || public.epigraph_principal_id()::text \
                            AND g.kind = 'personal')) AS id) home \
              WHERE home.id = ANY(public.epigraph_session_groups())",
        )
        .execute(&mut *conn)
        .await
        .map_err(map_vis_error)?;
        Ok(())
    }

    /// Move private claims (`('group', home)`) into a team the session principal
    /// writes. All or nothing. One `claim.shared_with_team` audit row is written
    /// (migration 206 section 5). With `hull` (migration 456) their saved
    /// revisions private to the same home group move too, and the outcomes
    /// list them ([`VisibilityActOutcome::revision_of`]).
    ///
    /// # Errors
    /// As [`Self::publicize_conn`].
    ///
    /// Call `epigraph_engine::visibility_act::share_claims_with_team` instead,
    /// for the same reason; the same ratchet holds it.
    pub async fn share_with_team_conn(
        conn: &mut PgConnection,
        claim_ids: &[Uuid],
        group_id: Uuid,
        reason: &str,
        hull: bool,
    ) -> Result<Vec<VisibilityActOutcome>, DbError> {
        let rows = sqlx::query_as::<_, (Uuid, String, Option<Uuid>)>(
            "SELECT claim_id, outcome, reached_from \
               FROM public.epigraph_share_claims_with_team($1, $2, $3, $4)",
        )
        .bind(claim_ids)
        .bind(group_id)
        .bind(reason)
        .bind(hull)
        .fetch_all(&mut *conn)
        .await
        .map_err(map_vis_error)?;
        outcomes_or_refusal("share_claims_with_team", rows, &["shared"])
    }

    /// Lock, in one id-ordered statement, every claim that
    /// [`Self::share_with_team_conn`] with these arguments locks and those of
    /// `also` the session reads (migration 479,
    /// `epigraph_lock_claims_for_share`). Call it before anything in the
    /// transaction locks a claim. For a call the act would refuse as a whole
    /// it locks nothing; the act then says why.
    ///
    /// On a database without 479 it does nothing: that share locks its own
    /// claims only.
    ///
    /// # Errors
    /// As [`Self::share_with_team_conn`]: `State` for `VIS04` (retry), `Input`
    /// for `VIS03`.
    pub async fn lock_for_share_conn(
        conn: &mut PgConnection,
        claim_ids: &[Uuid],
        group_id: Uuid,
        hull: bool,
        also: &[Uuid],
    ) -> Result<(), DbError> {
        let there: bool = sqlx::query_scalar(
            "SELECT to_regprocedure(\
               'public.epigraph_lock_claims_for_share(uuid[], uuid, boolean, uuid[])') IS NOT NULL",
        )
        .fetch_one(&mut *conn)
        .await?;
        if there {
            sqlx::query("SELECT public.epigraph_lock_claims_for_share($1, $2, $3, $4)")
                .bind(claim_ids)
                .bind(group_id)
                .bind(hull)
                .bind(also)
                .execute(&mut *conn)
                .await
                .map_err(map_vis_error)?;
        }
        Ok(())
    }

    /// Narrow the caller's own claims, or take back the caller's own act
    /// (migrations 396 and 455, `epigraph_narrow_claims`): `to` [`NarrowTo::Group`] takes public claims
    /// back to their group, [`NarrowTo::Private`] takes team claims back to
    /// the caller's home group. Admitted only for a person, and only when the
    /// act removes no current reader or falls inside the undo window of the
    /// caller's own publicize or share of the claim (and nobody outside the
    /// narrower audience has built on it since). A claim someone else wrote
    /// is admitted by that window alone, and only while no later act has
    /// replaced the caller's (migration 455).
    /// All or nothing; one `claim.narrowed` audit row. A
    /// [`NarrowRun::Rehearsal`] is the same narrowing, for the caller to roll
    /// back.
    ///
    /// Nothing is refolded: a cached belief folded for a wider audience leaks
    /// nothing to a narrower one, so no `epigraph_engine` step follows the
    /// definer here.
    ///
    /// It waits for the links being written to the claims. One that lands
    /// during the wait does not count as built on and is narrowed with the
    /// claim; the next request finds it. A caller that waits for something
    /// else first calls [`Self::note_links_before_take_back_conn`] before that.
    ///
    /// The author records a publicize or share had opened go back with the
    /// claims, unless something else names them (migration 516):
    /// [`Self::narrowed_author_outcomes_conn`].
    ///
    /// # Errors
    /// `DbError::NotFound` for a claim the caller cannot read (as if missing);
    /// `DbError::Refused` for the act's refusals with nothing changed:
    /// `Authority` for `SHR11` (readers would lose it, outside the window),
    /// `SHR13` (built on), not a person, neither the caller's claim nor its act, not a
    /// member of its group; `State` for a claim not in the state the
    /// narrowing leaves, a sealed claim, no home group, and `VIS04`; `Input`
    /// for `VIS03`; `DbError::QueryFailed` for faults.
    pub async fn narrow_conn(
        conn: &mut PgConnection,
        claim_ids: &[Uuid],
        to: NarrowTo,
        run: NarrowRun<'_>,
    ) -> Result<Vec<NarrowOutcome>, DbError> {
        let rehearsal = match run {
            NarrowRun::Act { .. } => "off",
            NarrowRun::Rehearsal => "on",
        };
        sqlx::query("SELECT pg_catalog.set_config('epigraph.narrowing_rehearsal', $1, true)")
            .bind(rehearsal)
            .execute(&mut *conn)
            .await?;
        let rows = sqlx::query_as::<_, (Uuid, String, Option<i64>, Option<String>)>(
            "SELECT claim_id, outcome, readers_losing, admitted_by \
               FROM public.epigraph_narrow_claims($1, $2, $3)",
        )
        .bind(claim_ids)
        .bind(to.as_str())
        .bind(run.audited_reason())
        .fetch_all(&mut *conn)
        .await
        .map_err(map_vis_error)?;
        narrow_outcomes_or_refusal(rows)
    }

    /// Read the links a take-back of `claim_ids` and of the lineages of `plans`
    /// judges by (migration 545, `epigraph_links_before_take_back`), and keep
    /// them for this transaction: a link that lands from here on does not
    /// refuse it. Called before the act waits for a lock. Every later try of
    /// the same transaction uses the same links, also after a savepoint it made
    /// since is rolled back.
    ///
    /// # Errors
    /// `DbError::QueryFailed` for faults.
    pub async fn note_links_before_take_back_conn(
        conn: &mut PgConnection,
        claim_ids: &[Uuid],
        plans: &[Uuid],
    ) -> Result<(), DbError> {
        let rows = crate::WorkflowRepository::rows_of_lineages(&mut *conn, plans).await?;
        sqlx::query("SELECT public.epigraph_links_before_take_back($1, $2)")
            .bind(claim_ids)
            .bind(rows)
            .execute(&mut *conn)
            .await?;
        Ok(())
    }

    /// How `epigraph_publicize_claims` would classify each of `claim_ids` for
    /// the session principal on `conn`, without acting: `publicize`,
    /// `already_public`, `not_found`, or a `refused_*` outcome. Ordered by id,
    /// one row per distinct id.
    ///
    /// The definer itself classifies, so the preview cannot disagree with the
    /// act about who may move what (backlog 02d9e9a1: a selection reuses the
    /// migration-206 definers unchanged and adds no authority). Each call
    /// hands it one extra id that names no claim (a fresh v4), which the
    /// definer classifies `not_found`; a call with any outcome other than an
    /// accepted one returns its classification before it changes anything
    /// (the early return after classifying, re-stated by 242 and 284). The
    /// call also runs inside a savepoint that is always rolled back, so even
    /// a definer that one day acted on such a call leaves nothing behind:
    /// no move, no audit row, no row lock.
    ///
    /// # Errors
    /// `DbError::Refused` for the definer's own refusals of the whole call
    /// (`VIS01` no principal, `VIS03`); `DbError::QueryFailed` for faults.
    pub async fn preview_publicize_conn(
        conn: &mut PgConnection,
        claim_ids: &[Uuid],
    ) -> Result<Vec<VisibilityActOutcome>, DbError> {
        preview_conn(conn, claim_ids, None).await
    }

    /// How `epigraph_share_claims_with_team` would classify each of
    /// `claim_ids` for a share into `group_id` by the session principal on
    /// `conn`, without acting: `share`, `not_found`, or a `refused_*`
    /// outcome. As [`Self::preview_publicize_conn`].
    ///
    /// # Errors
    /// As [`Self::preview_publicize_conn`].
    pub async fn preview_share_with_team_conn(
        conn: &mut PgConnection,
        claim_ids: &[Uuid],
        group_id: Uuid,
        hull: bool,
    ) -> Result<Vec<VisibilityActOutcome>, DbError> {
        preview_conn(conn, claim_ids, Some((group_id, hull))).await
    }

    /// Forget the author report of an earlier act in this transaction, so
    /// [`Self::author_outcomes_conn`] answers for the next one only.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the statement fails.
    pub async fn clear_author_outcomes_conn(conn: &mut PgConnection) -> Result<(), DbError> {
        sqlx::query("SELECT pg_catalog.set_config('epigraph.author_widening_report', '', true)")
            .execute(&mut *conn)
            .await?;
        Ok(())
    }

    /// What the widening act that just ran on this transaction did with the
    /// authors (migration 476's report, in the act's order). The names are
    /// read on the caller's own session, so one it may not read is left out.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if a read fails; `DbError::InvalidData` for a
    /// report that is not the act's.
    pub async fn author_outcomes_conn(
        conn: &mut PgConnection,
    ) -> Result<Vec<AuthorOutcome>, DbError> {
        author_report(conn, "epigraph.author_widening_report", |a| {
            a.outcome == "widened"
        })
        .await
    }

    /// What the take-back that just ran on this transaction did with the
    /// author records (migration 516's report); empty when it touched none, and
    /// on a database below 516. The narrowing clears the report of an earlier
    /// one itself.
    ///
    /// # Errors
    /// As [`Self::author_outcomes_conn`].
    pub async fn narrowed_author_outcomes_conn(
        conn: &mut PgConnection,
    ) -> Result<Vec<AuthorOutcome>, DbError> {
        author_report(conn, "epigraph.author_narrowing_report", |_| true).await
    }

    /// What the take-back that just ran on this transaction did with the
    /// documents an act had opened with its claims (migration 570's report);
    /// empty when there was none, and on a database below 570. The narrowing
    /// clears the report of an earlier one itself.
    ///
    /// # Errors
    /// As [`Self::author_outcomes_conn`].
    pub async fn narrowed_document_outcomes_conn(
        conn: &mut PgConnection,
    ) -> Result<Vec<DocumentOutcome>, DbError> {
        act_report(conn, "epigraph.document_narrowing_report").await
    }

    /// Saved revisions of `claim_ids` (the `supersedes` neighbours and the
    /// step-lineage siblings, one hop, a rejected proposal aside) that the
    /// viewer reads and that are not where their claim is: for a claim just
    /// widened (`widened`), those still in a group that is not the claim's;
    /// for one just narrowed, those still public or another group's.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn revisions_apart_conn(
        conn: &mut PgConnection,
        viewer: &Viewer,
        claim_ids: &[Uuid],
        widened: bool,
    ) -> Result<Vec<Uuid>, DbError> {
        let sql = viewer.splice(
            "SELECT DISTINCT o.id \
               FROM claims c \
               CROSS JOIN LATERAL ( \
                    SELECT c.supersedes AS id WHERE c.supersedes IS NOT NULL \
                    UNION ALL \
                    SELECT s.id FROM claims s WHERE s.supersedes = c.id \
                    UNION ALL \
                    SELECT b.id FROM claims b WHERE b.step_lineage_id = c.step_lineage_id \
               ) n \
               JOIN claims o ON o.id = n.id \
              WHERE c.id = ANY($1) AND NOT o.id = ANY($1) \
                AND o.candidate_state IS DISTINCT FROM 'rejected' \
                AND (o.visibility = 'group' OR NOT $2) \
                AND (o.visibility::text, CASE WHEN o.visibility = 'group' \
                                              THEN o.owner_group_id END) \
                    IS DISTINCT FROM (c.visibility::text, CASE WHEN c.visibility = 'group' \
                                                               THEN c.owner_group_id END) \
                /* {VISIBILITY:o} */ \
              ORDER BY o.id",
            3,
        );
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql)
            .bind(claim_ids)
            .bind(widened);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(&mut *conn).await?)
    }

    /// Of `claim_ids`, those this SESSION cannot write: the claim is not
    /// readable under its row security, or its owner group is not in the
    /// session's writable set (`epigraph_writable_groups()`). Used after a
    /// widening act, before the moved claims' cached belief is refolded on the
    /// same session (`epigraph_engine::visibility_act`): a claim listed here
    /// would take no refold, and keep a value folded for its old audience.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn claims_not_writable_on_session(
        conn: &mut PgConnection,
        claim_ids: &[Uuid],
    ) -> Result<Vec<Uuid>, DbError> {
        Ok(sqlx::query_scalar::<_, Uuid>(
            "SELECT i.id FROM unnest($1::uuid[]) AS i(id) \
              WHERE NOT EXISTS (SELECT 1 FROM claims c \
                                 WHERE c.id = i.id \
                                   AND c.owner_group_id = ANY(public.epigraph_writable_groups())) \
              ORDER BY i.id",
        )
        .bind(claim_ids)
        .fetch_all(&mut *conn)
        .await?)
    }

    /// Of `claim_ids`, the private ones whose owner group this SESSION does not
    /// write (`epigraph_writable_groups()`). A public claim is never listed, nor
    /// is one the session cannot read: the caller answers for that first.
    ///
    /// `POST /api/v1/analyses` asks it: an analysis that concludes on private
    /// claims of several groups is owned by its agent's personal group
    /// (migration 472), so its own row policy does not ask who writes theirs.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn private_claims_not_writable_on_session(
        conn: &mut PgConnection,
        claim_ids: &[Uuid],
    ) -> Result<Vec<Uuid>, DbError> {
        Ok(sqlx::query_scalar::<_, Uuid>(
            "SELECT c.id FROM claims c \
              WHERE c.id = ANY($1) AND c.visibility <> 'public' \
                AND (c.owner_group_id = ANY(public.epigraph_writable_groups())) IS NOT TRUE \
              ORDER BY c.id",
        )
        .bind(claim_ids)
        .fetch_all(&mut *conn)
        .await?)
    }

    /// After a widening act refolded `claim_id`'s cached belief for its new
    /// audience (`epigraph_engine::visibility_act`), set its `truth_value` to
    /// that refolded BetP (`pignistic_prob`, clamped to `[0, 1]`; NaN reads as
    /// 0.5, as `TruthValue::clamped`), on the act's own stamped transaction.
    /// Returns whether the row was written.
    ///
    /// Several writers persist `truth_value` as a copy of the fold they just
    /// cached (`submit_claim`, `update_with_evidence`), so it can carry a BBA
    /// the new audience may not read (evidence pinned behind, a private edge
    /// source); a copy that a later recompute left stale carries it as well.
    /// The refolded cache is admissible by construction, so it is the value
    /// served from now on. That holds for workflow, step and procedural claims
    /// too: `report_workflow_outcome` persists the same fold copy, and a
    /// workflow's outcome track (the REST outcome route's Bayesian update) is
    /// itself derived from outcome reports the new audience may not read, so
    /// they are written like any other claim. Not written:
    /// * a claim with no cache (`pignistic_prob IS NULL`);
    /// * a claim at the deprecation marker (`truth_value` 0.05, whether or not
    ///   it is current): the marker is a state set by a retirement
    ///   (`deprecate_claim`, `deprecate_workflow`'s claim-side retirement) or
    ///   a step's soft delete written before migration 364 (`delete_step`
    ///   left the step current; it now retires the plan's membership edge and
    ///   writes no truth), not a fold, so it carries no input, and writing
    ///   over it would revive what was retired;
    /// * a claim whose `truth_value` already equals the new value;
    /// * a claim whose owner group `viewer` does not write (the write gate).
    ///
    /// The guards read only the claim's own row, so what the session can see
    /// of the claim's edges or workflow rows cannot change what is written.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the write fails.
    pub async fn mirror_refolded_cache_into_truth_conn(
        conn: &mut PgConnection,
        viewer: &Viewer,
        claim_id: Uuid,
    ) -> Result<bool, DbError> {
        let sql = viewer.splice_write(
            "WITH n AS ( \
                     SELECT c.id, \
                            CASE WHEN c.pignistic_prob = 'NaN'::float8 THEN 0.5::float8 \
                                 ELSE LEAST(GREATEST(c.pignistic_prob, 0.0::float8), 1.0::float8) \
                            END AS tv \
                       FROM claims c \
                      WHERE c.id = $1 \
                        AND c.pignistic_prob IS NOT NULL \
                        AND abs(c.truth_value - 0.05) > 1e-9) \
                 UPDATE claims AS u SET truth_value = n.tv, updated_at = NOW() \
                   FROM n \
                  WHERE u.id = n.id AND u.truth_value IS DISTINCT FROM n.tv \
                  /* {WRITABLE:u} */ \
                 RETURNING u.id",
            2,
        );
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql).bind(claim_id);
        // Conditional: a `Bypass` viewer renders no `$2`.
        if let Some(w) = viewer.writable_bind() {
            q = q.bind(w);
        }
        Ok(q.fetch_optional(&mut *conn).await?.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Migrations 206 and 209's VIS codes, each answered by its kind with
    /// the database's text; anything else is the ordinary conversion.
    #[test]
    fn vis_codes_are_answered_by_their_kind() {
        use crate::errors::fake_db::{error, shape};
        for (code, message, want) in [
            ("42501", "VIS01: x", "Refused(Authority): VIS01: x"),
            ("42501", "VIS02: x", "Refused(Authority): VIS02: x"),
            ("22023", "VIS03: x", "Refused(Input): VIS03: x"),
            ("40001", "VIS04: x", "Refused(State): VIS04: x"),
            ("42501", "VIS05: x", "Refused(Authority): VIS05: x"),
            ("55000", "VIS06: x", "Refused(State): VIS06: x"),
            ("P0001", "VIS07: x", "QueryFailed"),
            (
                "40P01",
                "deadlock detected",
                "Refused(State): another change to the same claims was running at the same time, \
                 so the database stopped this one; nothing was changed: retry the call",
            ),
            ("40001", "could not serialize access", "QueryFailed"),
            ("40001", "AGM12: x", "Refused(State): AGM12: x"),
            ("P0001", "AGM12: x", "QueryFailed"),
            ("22023", "AGM11: x", "QueryFailed"),
            ("P0001", "x VIS01: x", "QueryFailed"),
            ("OPL02", "OPL02: x", "OperatorScopeRefused: OPL02: x"),
            ("P0001", "PVS01: x", "QueryFailed"),
        ] {
            assert_eq!(
                shape(&map_vis_error(error(code, message))),
                want,
                "{message}"
            );
        }
    }

    fn g(n: u8) -> Uuid {
        Uuid::from_bytes([n; 16])
    }

    /// Migration 430's share outcome has its own words and is an authority
    /// refusal; the pre-430 name keeps its words for a database below 430.
    #[test]
    fn the_owner_group_writer_refusal_is_worded_and_an_authority_refusal() {
        let text = refusal_text("refused_not_writer");
        assert!(text.contains("live writer or admin"), "{text}");
        assert_ne!(refusal_text("refused_not_author"), "refused");
        let rows = vec![(g(1), "refused_not_writer".to_string(), None)];
        match outcomes_or_refusal("share_claims_with_team", rows, &["shared"]) {
            Err(DbError::Refused {
                kind: RefusalKind::Authority,
                message,
            }) => assert!(message.contains("live writer or admin"), "{message}"),
            other => panic!("expected an authority refusal, got {other:?}"),
        }
    }

    /// Every sealed row a narrowing is refused for is the claim's state (a
    /// conflict), as it is for the widening acts.
    #[test]
    fn a_narrowing_held_by_a_sealed_row_is_a_state_refusal() {
        for o in [
            "refused_sealed",
            "refused_sealed_version",
            "refused_sealed_evidence",
            "refused_sealed_edge",
        ] {
            match narrow_outcomes_or_refusal(vec![(g(1), o.to_string(), None, None)]) {
                Err(DbError::Refused {
                    kind: RefusalKind::State,
                    message,
                }) => assert!(message.contains("sealed"), "{o}: {message}"),
                other => panic!("{o}: expected a state refusal, got {other:?}"),
            }
        }
    }

    #[test]
    fn labels_follow_owner_and_visibility() {
        assert_eq!(label_of(Visibility::Public, g(1), g(1)), "public");
        assert_eq!(label_of(Visibility::Group, g(1), g(1)), "private");
        assert_eq!(label_of(Visibility::Group, g(2), g(1)), "team");
    }

    #[test]
    fn not_found_wins_and_refusals_change_nothing() {
        let rows = vec![
            (g(1), "refused_not_admin".to_string(), None),
            (g(2), "not_found".to_string(), None),
        ];
        assert!(matches!(
            outcomes_or_refusal("x", rows, &["publicized"]),
            Err(DbError::NotFound { id, .. }) if id == g(2)
        ));
        let rows = vec![(g(1), "refused_sealed".to_string(), None)];
        assert!(matches!(
            outcomes_or_refusal("x", rows, &["publicized"]),
            Err(DbError::Refused {
                kind: RefusalKind::State,
                ..
            })
        ));
        let rows = vec![
            (g(1), "refused_sealed".to_string(), None),
            (g(3), "refused_not_admin".to_string(), None),
        ];
        assert!(matches!(
            outcomes_or_refusal("x", rows, &["publicized"]),
            Err(DbError::Refused {
                kind: RefusalKind::Authority,
                ..
            })
        ));
        let rows = vec![
            (g(1), "publicized".to_string(), None),
            (g(2), "already_public".to_string(), None),
        ];
        assert_eq!(
            outcomes_or_refusal("x", rows, &["publicized", "already_public"])
                .unwrap()
                .len(),
            2
        );
    }

    /// A refused revision the caller did not name is reported with the claim
    /// that brought it in; a refusal of a named claim is not.
    #[test]
    fn a_refused_revision_names_the_claim_it_belongs_to() {
        let refusal = |of| {
            let rows = vec![(g(2), "refused_sealed".to_string(), of)];
            match outcomes_or_refusal("share_claims_with_team", rows, &["shared"]) {
                Err(DbError::Refused { message, .. }) => message,
                other => panic!("expected a refusal, got {other:?}"),
            }
        };
        let text = refusal(Some(g(1)));
        assert!(
            text.contains(&format!("{} (a saved revision of {})", g(2), g(1))),
            "{text}"
        );
        assert!(!refusal(None).contains("saved revision"));
    }

    /// Migration 242's outcome is an AUTHORITY refusal (403 / INVALID_REQUEST),
    /// never a state one, and its text names the reason rather than the
    /// catch-all "refused".
    #[test]
    fn an_operated_agent_refusal_is_an_authority_refusal_that_says_why() {
        let rows = vec![(g(1), "refused_not_human".to_string(), None)];
        match outcomes_or_refusal("share_claims_with_team", rows, &["shared"]) {
            Err(DbError::Refused {
                kind: RefusalKind::Authority,
                message,
            }) => assert!(message.contains("registered person"), "{message}"),
            other => panic!("expected an authority refusal, got {other:?}"),
        }
    }
}
