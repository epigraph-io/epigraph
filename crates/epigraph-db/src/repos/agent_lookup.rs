//! Find an agent (a person, an LLM agent, a system identity) by name, and the
//! card that tells near-duplicates apart.
//!
//! Serves `GET /api/v1/agents/search` and the MCP tools `find_agent` and
//! `get_agent`, which all call [`AgentLookupRepository`] and nothing else, on
//! the caller's viewer-stamped connection (`read_as`). The ingest author path
//! calls the matcher alone ([`AgentLookupRepository::match_by_name`]).
//!
//! # A new disclosure surface, held to what the caller could already read
//!
//! Every `agents` row but a group's author node is readable by every session
//! (migration 077 section 9's `agents_identity`; since migration 405 a row
//! with a `scope_group_id` is read by that group's members only, and every
//! read here is on the caller's stamped connection, so such a row is absent
//! for anyone else), and `GET /api/v1/agents/:id` answers for any id, so the
//! EXISTENCE of an unscoped agent, its `public_key` and `created_at` are not
//! secrets. Its NAME is shown only when migration 309's
//! `epigraph_agent_disclosure` admits the caller's stamped session (spec
//! `docs/superpowers/specs/2026-11-24-human-identity-visibility-design.md`):
//! every non-human agent is named to everyone; a human principal only to
//! itself, a privileged session, a teammate, everyone once it opted in or
//! once it or an agent bound to it made a public assertion of any kind
//! (claim, challenge, assessment BBA, ingest record; 339) from the binding's start,
//! whoever can read a claim one of them filed while bound, and whoever can
//! read a paper whose authorship one of them countersigned (migrations
//! 325, 332, 334). Everything on a card is computed under that
//! decision and the caller's [`Viewer`], and every rule below makes a fact
//! the caller may not see produce EXACTLY what an agent without that fact
//! produces (never a distinguishable "hidden"):
//!
//! * `display_name`, and matching on it: only when `named`. An UNNAMED human
//!   is never found by its name, prefix or trigram, never takes a candidate
//!   slot by it and never moves `candidates_truncated`, and its card reads as
//!   a nameless OAuth service principal's (operator ruling C7): shown, and
//!   found, under its own `oauth:<client row id>` placeholder (migration
//!   322), `kind: unknown`, no roles, no attachments. Its id is never
//!   withheld.
//! * `orcid` / `ror_id`, and matching on them: only when `details` (the
//!   profile is public, the caller is the agent, or shares a live group with
//!   it, or is privileged; and, for a human, it is `named`). A private ORCID
//!   never matches, so it is not an oracle. `properties` (`full_name`,
//!   `email`, `affiliations`) is never matched and never returned.
//! * `operator_human` (the human the agent is currently bound to): its ID is
//!   shown to EVERY reader, by design: who an agent acts for is public, like
//!   the claims it files. Its NAME follows the disclosure rule (the operator
//!   approved that an outsider then learns "this id is some human"). It is
//!   read from the binding RECORD
//!   (`operator_binding_sql`: the agent's LIVE operator link, else its
//!   unrevoked client allowance); a retired link or a revoked allowance
//!   names nobody. Never inferred from an `OPERATED_BY` edge, which any edge
//!   writer can add, and never from client, registration or membership
//!   status, which would let a reader watch a suspension. The agent's model,
//!   prompt snapshot and prompt text are NOT on the card; they stay behind
//!   the prompt-history gate ([`D4_OPERATOR_GATE_SQL`]).
//! * `kind`: derived from EVIDENCE, never from `agents.agent_type` alone
//!   (the legacy create path defaulted every row to `'human'`). Each evidence
//!   arm is consulted only when the caller may see that evidence; a hidden arm
//!   falls through, so an agent whose only evidence is hidden reads exactly as
//!   one with no evidence (`unknown`). See [`AgentKind`]. One arm is the
//!   reverse of `operator_human`: an agent some agent's binding names
//!   (`operator_of_bound_agent`, [`bound_operator_sql`]) reads as a human to
//!   every reader it is NAMED to (an unnamed human shows no human
//!   evidence); it is derived from the same binding rule, so it never
//!   disagrees with the forward field and reads no status.
//! * `roles`: migration 198's `epigraph_disclosed_role_assignments`: for any
//!   agent, the assignments of roles that neither elevate nor read the audit
//!   trail whose window is open now (exactly what 123's public projection
//!   shows, and decided by the window alone, so client or registration
//!   status never moves it), plus the caller's own assignments of any role.
//! * `role_attachments`: migration 269's `epigraph_disclosed_role_attachments`:
//!   the roles an (LLM) agent is attached to (166 `role_agents`: the agents a
//!   role runs) that are not detached and inside their window now (a
//!   roster, not the set 179 admits: a succession copy of a detached root
//!   still lists, a future-dated row does not), shown only to the agent
//!   itself, its LIVE human (`epigraph_human_of(agent, true)`, the binding
//!   `operator_human` shows; a retired link's former operator sees none) and
//!   a privileged (maintenance) session; an elevated request viewer on the
//!   application role is not one (as for 198's elevating roles). The two
//!   principal arms trust the stamped principal setting, which any login
//!   holding the application DSN can set (migration 269's header). No
//!   outsider arm: 166 writes no public projection of an attachment, so to
//!   everyone else an attached agent's card reads exactly as an unattached
//!   one's.
//! * counts: computed under the caller's viewer with the canonical splice
//!   markers, so a claim or paper edge the caller cannot read never moves a
//!   number. Only in-force edges carrying the ingest-written marker count
//!   (proved by the marker, never by an edge's shape), and an authorship
//!   awaiting its author's countersignature is reported apart (see
//!   [`CardCounts`]). Capped at [`COUNT_CAP`] so a fleet agent with
//!   10^5 claims cannot stall a request.
//!
//! # Matching
//!
//! Case-insensitive and accent-folded ([`fold_sql`], applied in SQL to BOTH
//! the stored name and the query, so the two can never fold differently).
//! Ranked: ORCID / ROR exact > folded exact > folded prefix (of the name or of
//! one of its words) > trigram similarity ([`TRIGRAM_THRESHOLD`], pg_trgm),
//! then by similarity, then oldest first. No extension beyond pg_trgm
//! (migration 001) is needed: `unaccent` is not assumed.
//!
//! Filters (`kind`, `role`) apply BEFORE the limit: the matcher ranks a
//! bounded candidate set ([`CANDIDATE_POOL`]), the cards are built for it, the
//! filters drop cards, and the result is cut to `limit`. A name shared by
//! more than [`CANDIDATE_POOL`] agents reports `candidates_truncated: true`.
//!
//! Runtime `sqlx::query_as` throughout, so no `.sqlx/` cache entry is needed.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::errors::DbError;
use crate::repos::edge::EDGE_IN_FORCE;
use crate::repos::ingest_written::{ingest_written_edge_sql, same_ingest_sql};
use crate::visibility::Viewer;

/// Shortest accepted query, in characters after trimming.
pub const NAME_QUERY_MIN_CHARS: usize = 2;
/// Longest accepted query, in characters.
pub const NAME_QUERY_MAX_CHARS: usize = 200;
/// Default number of results.
pub const FIND_AGENT_DEFAULT_LIMIT: i64 = 10;
/// Most results one call returns.
pub const FIND_AGENT_MAX_LIMIT: i64 = 25;
/// How many ranked name matches are carded and filtered before the limit.
/// Also the cap migration 198's reader enforces per call (200).
pub const CANDIDATE_POOL: i64 = 200;
/// pg_trgm's default `similarity_threshold`.
pub const TRIGRAM_THRESHOLD: f64 = 0.3;
/// Counts stop here; a capped count is reported as this value with
/// `capped: true`.
pub const COUNT_CAP: i64 = 10_000;

/// The prompt-history gate (design D4, migration 161), as a SQL boolean over
/// an agent expression `{agent}`, binding the caller's principal at `$P` and
/// the admin bit ([`Viewer::bypass_bind`]: a bypass or elevated viewer) at
/// `$A`. True when the caller is the human `epigraph_human_of({agent}, false)`
/// names, or an admin. A NULL principal (an unstamped or anonymous caller)
/// is never admitted. It omits 161's unarmed-scopes
/// `epigraph_is_instance_admin` arm, so it admits a subset of what 161
/// admits: never more.
///
/// It gates an agent's PROMPT STATE (model, prompt snapshot, prompt text),
/// never the agent's human: the human's id is shown to every reader (the card's
/// `operator_human`). The card itself shows no prompt state and does not use
/// this gate; it is the shared text for a surface that does.
pub const D4_OPERATOR_GATE_SQL: &str = "($A::bool OR ($P::uuid IS NOT NULL \
     AND public.epigraph_human_of({agent}, false) = $P::uuid))";

/// [`D4_OPERATOR_GATE_SQL`] with its placeholders filled.
#[must_use]
pub fn d4_operator_gate(agent_expr: &str, principal_bind: usize, admin_bind: usize) -> String {
    D4_OPERATOR_GATE_SQL
        .replace("{agent}", agent_expr)
        .replace("$P", &format!("${principal_bind}"))
        .replace("$A", &format!("${admin_bind}"))
}

/// The accent-, case- and punctuation-folding of a text expression, in SQL.
///
/// NFD-decompose, drop the combining marks (U+0300..U+036F), spell out the
/// letters that do not decompose (`ß` → `ss`, `æ` → `ae`, `ø` → `o`, `ł` →
/// `l`, ...), drop apostrophes (`O'Brien`, `O’Brien` and `OBrien` fold
/// alike), turn hyphens, dashes, periods and commas into spaces
/// (`Jean-Pierre` folds as `jean pierre`, so each part is a word for the
/// prefix tier), lower-case, and collapse whitespace. Built-in functions
/// only: no `unaccent`.
///
/// `lower()` follows the database's collation: under a libc or ICU UTF-8
/// collation it folds Greek, Cyrillic and other cased scripts too; under the
/// `C` collation it folds ASCII only, so non-Latin names then match
/// case-sensitively. The query and the stored name always fold on the same
/// database, so the two sides never fold differently.
#[must_use]
pub fn fold_sql(expr: &str) -> String {
    format!(
        "pg_catalog.btrim(pg_catalog.regexp_replace(pg_catalog.lower(\
           pg_catalog.regexp_replace(pg_catalog.regexp_replace(\
           pg_catalog.translate(\
             pg_catalog.replace(pg_catalog.replace(pg_catalog.replace(pg_catalog.replace(\
             pg_catalog.replace(pg_catalog.replace(pg_catalog.replace(pg_catalog.replace(\
               pg_catalog.regexp_replace(pg_catalog.normalize({expr}, 'NFD'), \
                                         '[\\u0300-\\u036f]', '', 'g'), \
             'ß', 'ss'), 'ẞ', 'SS'), 'æ', 'ae'), 'Æ', 'AE'), 'œ', 'oe'), 'Œ', 'OE'), \
             'þ', 'th'), 'Þ', 'TH'), \
             'øØłŁđĐħĦŧŦıðÐ', 'oOlLdDhHtTidD'), \
           '[''’ʼ]', '', 'g'), \
           '[‐‑‒–—―.,-]', ' ', 'g')), \
         '\\s+', ' ', 'g'))"
    )
}

/// Strip the resolver prefix a ROR id may be written with, in SQL.
fn ident_sql(expr: &str) -> String {
    format!(
        "pg_catalog.lower(pg_catalog.btrim(pg_catalog.regexp_replace(pg_catalog.btrim({expr}), \
           '^https?://(www\\.)?(orcid\\.org|ror\\.org)/', '', 'i')))"
    )
}

/// The matcher's PLACEHOLDER candidates (operator ruling C7): every agent
/// linked to a `human` OAuth client (each human principal; 122's registered
/// operators are linked to one too), as `(id, display_name)` under the name it
/// reads as when UNNAMED, migration 322's `epigraph_unnamed_agent_name`. A
/// nameless service principal is found by its `oauth:<client row id>` name, so
/// an unnamed human must be found by its own the same way, and only when it is
/// unnamed: [`AgentLookupRepository::match_by_name`] and
/// [`AgentLookupRepository::exact_name_candidates`] keep such a row exactly
/// when the session may NOT see the real name, and the real-name row exactly
/// when it may. `oauth_clients` carries no row policy and the application
/// role SELECTs it (070), so this reads nothing a session could not.
const UNNAMED_PLACEHOLDER_ROWS_SQL: &str =
    "SELECT h.agent_id AS id, public.epigraph_unnamed_agent_name(h.agent_id) AS display_name \
       FROM (SELECT DISTINCT c.agent_id FROM public.oauth_clients c \
              WHERE c.client_type = 'human' AND c.agent_id IS NOT NULL) h";

/// An ORCID iD's 16-character key, in SQL, or NULL when `expr` is not one:
/// the resolver prefix (with or without a scheme) and every separator are
/// dropped and the check character upper-cased, so `0000-0002-0000-000x`,
/// `000000020000000X` and `https://orcid.org/0000-0002-0000-000X` are one key.
fn orcid_sql(expr: &str) -> String {
    let norm = format!(
        "pg_catalog.upper(pg_catalog.regexp_replace(pg_catalog.regexp_replace(\
           pg_catalog.btrim({expr}), '^(https?://)?(www\\.)?orcid\\.org/', '', 'i'), \
           '[^0-9A-Za-z]', '', 'g'))"
    );
    format!("(CASE WHEN {norm} ~ '^[0-9]{{15}}[0-9X]$' THEN {norm} END)")
}

/// The human an agent is CURRENTLY bound to, in SQL, read from the binding
/// RECORD alone so that no client, registration or membership event moves it
/// (its id is shown to every reader): when the agent has an operator link (107's
/// `epigraph_operator_of_author`), that link's operator while the link is
/// live, and nobody once it is retired; when it has no link, the operator its
/// unrevoked migration-149 client allowance names. NULL for an unbound agent.
///
/// This is `epigraph_human_of(agent, true)`'s structure with every status arm
/// left out: a linked agent is bound by its link alone and never falls back
/// to an allowance row (149's allowance arm requires the agent to hold no
/// link), and a retired link names nobody (the operator still owns the
/// agent's past claims, 107 section 7, but the agent never acts for it
/// again). It differs from that function in two ways, both on purpose:
///
/// * STATUS is never read, so a reader cannot watch a suspension: an
///   allowance whose client (or whose operator's human client) is not
///   active, that a second client of the agent suspends, or whose operator's
///   registration was revoked still names its operator until the allowance
///   itself is revoked; a live link names its operator whatever the
///   membership or registration state.
/// * STRUCTURE: a registered human that is also linked as an agent (an
///   operated agent, migration 123) names its link operator, where
///   `epigraph_human_of` names the principal itself.
///
/// Never inferred from an `OPERATED_BY` edge, which any edge writer can add.
fn operator_binding_sql(agent: &str) -> String {
    format!(
        "CASE WHEN EXISTS (SELECT 1 FROM public.epigraph_operator_of_author({agent})) \
              THEN (SELECT o.operator_id FROM public.epigraph_operator_of_author({agent}) o \
                     WHERE NOT o.retired) \
              ELSE (SELECT r.operator_id FROM public.author_binding_clients r \
                     WHERE r.agent_id = {agent} AND r.revoked_at IS NULL) END"
    )
}

/// SQL: true when some agent other than `{agent}` is CURRENTLY bound to it,
/// i.e. some agent's [`operator_binding_sql`] names it: the reverse of the
/// card's `operator_human`, derived from the forward rule itself so the two
/// can never disagree. The candidates are every agent a 107 link names it the
/// operator of (retired links included, through migration 269's
/// `epigraph_agents_linked_to_operator`, the inverse of
/// `epigraph_operator_of_author`) and every agent a 149 allowance row names it
/// for (revoked included); the forward rule then keeps only a live link, or
/// an unrevoked allowance of an unlinked agent. No status is read.
fn bound_operator_sql(agent: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM ( \
                   SELECT lk.agent_id FROM public.epigraph_agents_linked_to_operator({agent}) lk \
                   UNION \
                   SELECT al.agent_id FROM public.author_binding_clients al \
                    WHERE al.operator_id = {agent}) cand \
                  WHERE cand.agent_id <> {agent} \
                    AND ({binding}) = {agent})",
        binding = operator_binding_sql("cand.agent_id"),
    )
}

/// The `authored -> paper` edge property a document ingest writes as `true`
/// when it names an author it neither is nor operates: the authorship is the
/// ingester's word until that person countersigns. The agent card reads it
/// ([`authorship_pending_sql`]); every other reader of `authored` edges must
/// read it the same way.
pub const AUTHORSHIP_PENDING_PROPERTY: &str = "pending_countersign";

/// The property naming the agent that ingested the document, on an
/// `authored -> paper` edge marked [`AUTHORSHIP_PENDING_PROPERTY`]: the one
/// asserting the authorship.
pub const AUTHORSHIP_INGESTED_BY_PROPERTY: &str = "ingested_by";

/// SQL: true when the `authored` edge aliased `alias` awaits its author's
/// countersignature: [`AUTHORSHIP_PENDING_PROPERTY`] is JSON `true` and the
/// row carries no countersign decision (migration 208's
/// `epigraph_countersign_authorship` adds a reserved label instead of editing
/// the signed `properties`). An edge without the property (every
/// name-derived author, every legacy edge) is not pending. A confirmed row is
/// not pending; a declined row is retracted, so no in-force reader sees it.
#[must_use]
pub fn authorship_pending_sql(alias: &str) -> String {
    format!(
        "(COALESCE({alias}.properties ->> '{AUTHORSHIP_PENDING_PROPERTY}', 'false') = 'true' \
          AND NOT {countersigned})",
        countersigned = crate::repos::ingest_written::countersign_label_sql(
            alias,
            crate::repos::ingest_written::COUNTERSIGNED_BY_LABEL_PREFIX
        ),
    )
}

/// How a name matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchTier {
    /// The query is the agent's ORCID (visible to the caller).
    Orcid,
    /// The query is the agent's ROR id (visible to the caller).
    Ror,
    /// The folded name equals the folded query.
    Exact,
    /// The folded name, or one of its words, starts with the folded query.
    Prefix,
    /// Trigram similarity at or above [`TRIGRAM_THRESHOLD`].
    Trigram,
}

impl MatchTier {
    fn parse(s: &str) -> Result<Self, DbError> {
        Ok(match s {
            "orcid" => Self::Orcid,
            "ror" => Self::Ror,
            "exact" => Self::Exact,
            "prefix" => Self::Prefix,
            "trigram" => Self::Trigram,
            other => {
                return Err(DbError::InvalidData {
                    reason: format!("unknown match tier {other}"),
                })
            }
        })
    }
}

/// One ranked candidate of [`AgentLookupRepository::match_by_name`].
#[derive(Debug, Clone, Serialize)]
pub struct AgentNameMatch {
    pub agent_id: Uuid,
    pub display_name: Option<String>,
    pub tier: MatchTier,
    /// pg_trgm `similarity` of the folded name to the folded query (1.0 for
    /// an exact folded match; 0 for an identifier match on a nameless agent).
    pub score: f64,
    pub created_at: DateTime<Utc>,
}

/// What kind of identity an agent is, from the evidence the caller may see.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentKind {
    /// A role's graph node (`agent_type = 'role'`, migrations 123 / 165).
    Role,
    /// A registered system identity (migration 148's `system_agents`).
    System,
    /// A registered human operator (migration 122's `human_operators`), shown
    /// to the human itself and admins (registration status is never shown to
    /// anyone else, the human's own agents included), and to every caller
    /// when the human holds a disclosed role (only registered humans are
    /// granted roles; the window, not the current status, decides) or when
    /// some agent is currently bound to it (its card's `operator_human`, shown
    /// to every reader; the binding record, not the current status, decides).
    /// That arm TRUSTS the binding record as `operator_human` does: 122 refuses
    /// a NEW link to an operator that is not a registered human (and 149 an
    /// allowance), but a link recorded before 122 may name a non-human, which
    /// then reads as `human` here (it outranks `llm_model_on_profile`).
    Human,
    /// An agent with an LLM model on its (visible) profile, or, failing a
    /// derived author key, an agent currently bound to a human
    /// (`operator_human`).
    LlmAgent,
    /// An author node the document ingest created: its key is the
    /// deterministic name- (or ORCID-) derived key of `did_key_for_author`.
    /// That key's private half is `BLAKE3("author:{name}")` (or
    /// `"orcid:{id}"`), so ANYONE who knows the name or ORCID can compute it:
    /// the key identifies the node and must never verify a signature (since
    /// migration 230 such a node is stored with `key_kind = 'seed-derived'`,
    /// which every signature verifier refuses: `public_key_if_signer`,
    /// `verify_claim`, the edge verifier and the OAuth assertion check;
    /// backlogs bfc2eff8, 57943a39).
    IngestAuthor,
    /// No visible evidence (the legacy rows; `agent_type` is not evidence).
    Unknown,
}

impl AgentKind {
    /// Parse a `kind` filter (`llm_agent`, `ingest_author`, ...).
    ///
    /// # Errors
    /// `DbError::InvalidData` naming the accepted values.
    pub fn parse(s: &str) -> Result<Self, DbError> {
        Ok(
            match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
                "role" => Self::Role,
                "system" => Self::System,
                "human" => Self::Human,
                "llm_agent" | "llm" | "agent" => Self::LlmAgent,
                "ingest_author" | "author" => Self::IngestAuthor,
                "unknown" => Self::Unknown,
                other => {
                    return Err(DbError::InvalidData {
                        reason: format!(
                            "unknown kind {other:?}: expected one of human, llm_agent, system, \
                         role, ingest_author, unknown"
                        ),
                    })
                }
            },
        )
    }
}

/// An agent the card names (the human an agent is bound to).
#[derive(Debug, Clone, Serialize)]
pub struct AgentRef {
    pub id: Uuid,
    pub display_name: Option<String>,
}

/// One side of a live identity link (migration 371) shown on a card: on a
/// human's card, each document ingest author record linked to it
/// (`linked_identities`); on the record's own card, the human it is linked
/// to (`linked_to`).
#[derive(Debug, Clone, Serialize)]
pub struct LinkedIdentity {
    pub agent_id: Uuid,
    pub display_name: Option<String>,
    pub link_id: Uuid,
}

/// One live role assignment (or, in `role_attachments`, one live role
/// attachment) shown on a card.
#[derive(Debug, Clone, Serialize)]
pub struct CardRole {
    pub role: String,
    pub valid_from: DateTime<Utc>,
    pub valid_to: Option<DateTime<Utc>>,
}

/// Counts computed under the caller's viewer.
///
/// An authorship or attribution counts only when the document ingest wrote
/// it and it is in force. "The ingest wrote it" is never read from an edge's
/// shape or existence: every edge counted carries the ingest-written marker
/// ([`crate::ingest_written_edge_sql`]), which only the ingest walk can
/// write (migration 198's `edges_ingest_written_guard` refuses it to every
/// other writer, and drops it from an edge that is re-pointed). The marker
/// names the ingesting principal, not the document's truth: a principal that
/// ingests a fabricated document under a new name is counted for that name,
/// and the card says nothing more than that an ingest wrote it.
///
/// Each principal whose ingest states a fact keeps its own marked row of it
/// (see [`crate::ingest_written`]), so one paper can carry several
/// authorships of one agent, one per ingest that named it. Every count is of
/// distinct papers and claims.
///
/// * `authored_papers`: papers the agent has a marked, in-force
///   `authored -> paper` edge to that is not awaiting its countersignature.
///   "Not awaiting" is all it means: an edge without the pending mark (every
///   name-derived author, every edge an ingest wrote for its own principal)
///   counts, and a name-derived author node never countersigns anything.
/// * `pending_authored_papers`: papers whose only marked, in-force
///   authorships of the agent await its countersignature (an ingester named
///   it). A paper the agent also authored by an authorship not awaiting it is
///   counted in `authored_papers` only: another ingester's pending naming
///   neither blocks nor replaces the agent's own.
/// * `asserted_claims`: the agent's own claims, plus every claim it is
///   attributed by a marked, in-force `agent -asserts-> claim` edge BACKED by
///   one of its counted authorships: a marked, in-force `authored` edge, not
///   awaiting countersignature, to a paper whose marked, in-force `asserts`
///   edge names the same claim, all three written by ingests of ONE principal
///   ([`crate::same_ingest_sql`]). So each ingest that NAMES the agent credits
///   it with that ingest's claims, by that ingest's word; an ingest that does
///   not name it credits it with nothing, even under the same DOI; and a
///   pending authorship backs nothing.
///
/// Not counted, by design: edges written before the marker existed (until an
/// operator backfills them), any edge written over `POST /api/v1/edges`, and
/// the author names a workflow ingest attributes
/// (`agent -asserts-> claim` edges with `properties.source =
/// "workflow_attribution"`). Those are unverified names: no document, no
/// ingest-written marker and no countersign state stand behind them, so they
/// are never credited here or in a claim's `authored_by`. The agent that ran
/// the workflow ingest is recorded by its own `AUTHORED` edge on each claim
/// the call created, which these counts do not read either.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct CardCounts {
    /// Visible papers the agent has an in-force `authored` edge to that is not
    /// awaiting its countersignature (not "countersigned": a name-derived
    /// author is never countersigned, and is never pending either).
    pub authored_papers: i64,
    /// Visible papers whose only in-force `authored` edges from the agent were
    /// written by an ingester naming it and await its countersignature
    /// ([`AUTHORSHIP_PENDING_PROPERTY`]): the ingester's word, not the
    /// agent's, so never in `authored_papers`.
    pub pending_authored_papers: i64,
    /// Visible claims the agent asserts, each claim once: those it filed
    /// (`claims.agent_id`), and those a document ingest attributed to it (an
    /// in-force `asserts` edge from the agent, backed by that same ingest's
    /// in-force authorship of a paper asserting the claim, not awaiting
    /// countersignature).
    pub asserted_claims: i64,
    /// True when any count reached [`COUNT_CAP`] (the value shown is the cap).
    pub capped: bool,
}

/// What one caller may see about one agent.
#[derive(Debug, Clone, Serialize)]
pub struct AgentCard {
    pub id: Uuid,
    pub display_name: Option<String>,
    pub kind: AgentKind,
    /// The visible evidence `kind` was derived from (every arm the caller may
    /// see, not only the winning one): `role_node`, `system_registry`,
    /// `registered_human_operator`, `holds_disclosed_role`,
    /// `operator_of_bound_agent`, `llm_model_on_profile`,
    /// `bound_to_visible_human`, `name_derived_key`, `orcid_derived_key`.
    pub kind_evidence: Vec<&'static str>,
    pub roles: Vec<CardRole>,
    /// The roles this agent is attached to (166 `role_agents`): rows not
    /// detached and inside their window now, which is not the set 179 lets
    /// in (a succession copy of a detached root still lists; a future-dated
    /// row does not). Shown to the agent itself, its live human and a
    /// privileged (maintenance) session; empty for everyone else, an
    /// elevated application-role viewer included (migration 269).
    pub role_attachments: Vec<CardRole>,
    pub orcid: Option<String>,
    pub ror_id: Option<String>,
    /// The human this agent is currently bound to (its live operator link,
    /// else its unrevoked client allowance): its id is shown to every
    /// reader, its name under the disclosure rule. `None` for an unbound
    /// agent, a retired link, a revoked allowance and a human itself.
    pub operator_human: Option<AgentRef>,
    /// On a registered human's card: the document ingest's person author
    /// records an admin linked to it (migration 371), `[{agent_id,
    /// display_name, link_id}]`, whose papers and asserted claims `counts`
    /// includes. Shown only to a reader the human is NAMED to (migration 309's
    /// rule); to anyone else the card reads exactly as without the link.
    /// Empty for every other card.
    pub linked_identities: Vec<LinkedIdentity>,
    /// On a linked author record's own card: the human it is linked to, under
    /// the same rule. `None` otherwise.
    pub linked_to: Option<LinkedIdentity>,
    pub created_at: DateTime<Utc>,
    pub counts: CardCounts,
}

/// An agent the document ingest may be asked to attach as an author
/// ([`AgentLookupRepository::author_nodes`]).
#[derive(Debug, Clone)]
pub struct AuthorNode {
    pub id: Uuid,
    pub display_name: Option<String>,
    /// `agent_type = 'role'` (migrations 123 / 165): a role's graph node.
    pub is_role_node: bool,
    /// Registered in migration 148's `system_agents`.
    pub is_registered_system: bool,
    /// Holds a system role's legacy public-constant key (migration 148).
    pub has_reserved_key: bool,
    /// The agent's identity key (public), so the ingest can tell whether an
    /// explicit id is another author's name-derived node in the same document.
    pub public_key: Vec<u8>,
}

/// One `find_agent` result: the card and how its name matched.
#[derive(Debug, Clone, Serialize)]
pub struct AgentSearchHit {
    pub tier: MatchTier,
    pub score: f64,
    #[serde(flatten)]
    pub card: AgentCard,
}

/// `find_agent` parameters, validated by [`FindAgentQuery::new`].
#[derive(Debug, Clone)]
pub struct FindAgentQuery {
    name: String,
    kind: Option<AgentKind>,
    role: Option<String>,
    limit: i64,
}

impl FindAgentQuery {
    /// Validate a search.
    ///
    /// # Errors
    /// `DbError::InvalidData` for a name shorter than
    /// [`NAME_QUERY_MIN_CHARS`] or longer than [`NAME_QUERY_MAX_CHARS`], an
    /// unknown `kind`, or a blank `role`. `limit` is clamped to
    /// `1..=FIND_AGENT_MAX_LIMIT` (default [`FIND_AGENT_DEFAULT_LIMIT`]).
    pub fn new(
        name: &str,
        kind: Option<&str>,
        role: Option<&str>,
        limit: Option<i64>,
    ) -> Result<Self, DbError> {
        let name = name.trim();
        let n = name.chars().count();
        if !(NAME_QUERY_MIN_CHARS..=NAME_QUERY_MAX_CHARS).contains(&n) {
            return Err(DbError::InvalidData {
                reason: format!(
                    "name must be {NAME_QUERY_MIN_CHARS} to {NAME_QUERY_MAX_CHARS} characters \
                     (got {n})"
                ),
            });
        }
        let kind = kind
            .filter(|k| !k.trim().is_empty())
            .map(AgentKind::parse)
            .transpose()?;
        let role = match role.map(str::trim) {
            None => None,
            Some("") => {
                return Err(DbError::InvalidData {
                    reason: "role must not be blank".to_string(),
                })
            }
            Some(r) => Some(normalize_role_key(r)),
        };
        Ok(Self {
            name: name.to_string(),
            kind,
            role,
            limit: limit
                .unwrap_or(FIND_AGENT_DEFAULT_LIMIT)
                .clamp(1, FIND_AGENT_MAX_LIMIT),
        })
    }
}

/// `role:ndi-member` and `ndi-member` name the same catalog role.
fn normalize_role_key(r: &str) -> String {
    let r = r.trim().to_ascii_lowercase();
    if r.starts_with("role:") {
        r
    } else {
        format!("role:{r}")
    }
}

/// `find_agent`'s result.
#[derive(Debug, Clone, Serialize)]
pub struct FindAgentResult {
    pub results: Vec<AgentSearchHit>,
    /// True when more than [`CANDIDATE_POOL`] agents matched the name, so a
    /// filtered search may have missed some: narrow the name.
    pub candidates_truncated: bool,
}

/// Agent lookup: the matcher, the card, and the search that joins them.
pub struct AgentLookupRepository;

impl AgentLookupRepository {
    /// Agents whose name (or visible ORCID / ROR id) matches `query`, ranked,
    /// at most `limit` (clamped to `1..=CANDIDATE_POOL`).
    ///
    /// The reusable matcher. Runs on the caller's connection, which must be
    /// stamped from the caller's viewer (a `read_as` connection or a stamped
    /// transaction): migration 309's `epigraph_agent_disclosure` decides on
    /// that session whether a candidate's name may match (`named`) and
    /// whether its ORCID / ROR may (`details`). An unnamed human is never
    /// found by name, prefix, trigram, ORCID or ROR, exactly as a nameless
    /// agent is not.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn match_by_name(
        conn: &mut PgConnection,
        query: &str,
        limit: i64,
    ) -> Result<Vec<AgentNameMatch>, DbError> {
        Self::match_ranked(conn, query, limit.clamp(1, CANDIDATE_POOL)).await
    }

    /// [`Self::match_by_name`] without the clamp (`find` asks for one more
    /// than the pool, to tell "exactly the pool" from "more").
    async fn match_ranked(
        conn: &mut PgConnection,
        query: &str,
        limit: i64,
    ) -> Result<Vec<AgentNameMatch>, DbError> {
        // `hit` is the raw match over every agent (name, prefix, trigram,
        // identifier), MATERIALIZED so the disclosure predicate cannot be
        // pushed below it into the scan of `agents`: it runs once per raw
        // match, never once per agent. `ranked` then keeps a candidate only
        // on a tier the session may see (`named` for the name tiers,
        // `details` for ORCID / ROR), BEFORE the ORDER BY ... LIMIT, so a
        // hidden candidate never takes a pool slot, never shifts a rank and
        // is never counted by `find`'s `candidates_truncated` (spec 7, A1).
        // `cand` also carries each human principal's PLACEHOLDER row (`alt`,
        // operator ruling C7): kept exactly when the session may NOT see the
        // real name (`d.named <> h.alt`), so an unnamed human is found by its
        // `oauth:<client row id>` name as a nameless service principal is,
        // and never by its real one.
        let sql = format!(
            "WITH q AS ( \
                 SELECT {fold_q} AS f, {ident_q} AS ident, {orcid_q} AS orcid_q \
             ), q2 AS ( \
                 SELECT f, ident, orcid_q, \
                        pg_catalog.replace(pg_catalog.replace(pg_catalog.replace(f, '\\', '\\\\'), \
                                           '%', '\\%'), '_', '\\_') AS f_like \
                   FROM q \
             ), cand AS ( \
                 SELECT a.id, a.display_name, a.created_at, \
                        {fold_name} AS fname, \
                        {ident_orcid} AS orcid_k, {ident_ror} AS ror_k, false AS alt \
                   FROM agents a \
                 UNION ALL \
                 SELECT p.id, p.display_name, a.created_at, {fold_placeholder} AS fname, \
                        NULL::text AS orcid_k, NULL::text AS ror_k, true AS alt \
                   FROM ({placeholders}) p JOIN agents a ON a.id = p.id \
                  WHERE p.display_name IS NOT NULL \
             ), hit AS MATERIALIZED ( \
                 SELECT c.id, c.display_name, c.created_at, c.alt, \
                        COALESCE(c.orcid_k = q2.orcid_q, false) AS orcid_hit, \
                        COALESCE(q2.ident <> '' AND c.ror_k = q2.ident, false) AS ror_hit, \
                        COALESCE(c.fname = q2.f, false) AS exact_hit, \
                        COALESCE(c.fname LIKE q2.f_like || '%' \
                                 OR c.fname LIKE '% ' || q2.f_like || '%', false) AS prefix_hit, \
                        COALESCE(similarity(c.fname, q2.f), 0)::float8 AS score \
                   FROM cand c, q2 \
                  WHERE q2.f <> '' AND ( \
                        c.orcid_k = q2.orcid_q \
                     OR (q2.ident <> '' AND c.ror_k = q2.ident) \
                     OR c.fname = q2.f \
                     OR c.fname LIKE q2.f_like || '%' \
                     OR c.fname LIKE '% ' || q2.f_like || '%' \
                     OR similarity(c.fname, q2.f) >= $2) \
             ), ranked AS ( \
                 SELECT h.id, h.display_name, h.created_at, \
                        CASE \
                          WHEN NOT h.alt AND d.details AND h.orcid_hit THEN 'orcid' \
                          WHEN NOT h.alt AND d.details AND h.ror_hit THEN 'ror' \
                          WHEN h.exact_hit THEN 'exact' \
                          WHEN h.prefix_hit THEN 'prefix' \
                          ELSE 'trigram' \
                        END AS tier, \
                        h.score \
                   FROM hit h \
                  CROSS JOIN LATERAL public.epigraph_agent_disclosure(h.id) d \
                  WHERE (NOT h.alt AND d.details AND (h.orcid_hit OR h.ror_hit)) \
                     OR (d.named <> h.alt \
                         AND (h.exact_hit OR h.prefix_hit OR h.score >= $2)) \
             ) \
             SELECT id, display_name, created_at, tier, score FROM ranked \
              ORDER BY CASE tier WHEN 'orcid' THEN 0 WHEN 'ror' THEN 0 WHEN 'exact' THEN 1 \
                                 WHEN 'prefix' THEN 2 ELSE 3 END, \
                       score DESC, created_at, id \
              LIMIT $3",
            fold_q = fold_sql("$1::text"),
            ident_q = ident_sql("$1::text"),
            orcid_q = orcid_sql("$1::text"),
            fold_name = fold_sql("a.display_name"),
            ident_orcid = orcid_sql("a.orcid"),
            ident_ror = ident_sql("a.ror_id"),
            fold_placeholder = fold_sql("p.display_name"),
            placeholders = UNNAMED_PLACEHOLDER_ROWS_SQL,
        );
        type MatchRow = (Uuid, Option<String>, DateTime<Utc>, String, f64);
        let rows: Vec<MatchRow> = sqlx::query_as(&sql)
            .bind(query)
            .bind(TRIGRAM_THRESHOLD)
            .bind(limit)
            .fetch_all(&mut *conn)
            .await?;
        rows.into_iter()
            .map(|(agent_id, display_name, created_at, tier, score)| {
                Ok(AgentNameMatch {
                    agent_id,
                    display_name,
                    tier: MatchTier::parse(&tier)?,
                    score,
                    created_at,
                })
            })
            .collect()
    }

    /// The card of each of `ids` that exists, in `ids` order (duplicates and
    /// unknown ids dropped). At most [`CANDIDATE_POOL`] ids.
    ///
    /// # Errors
    /// `DbError::InvalidData` for more than [`CANDIDATE_POOL`] ids;
    /// `DbError::QueryFailed` if a read fails.
    pub async fn cards(
        conn: &mut PgConnection,
        viewer: &Viewer,
        ids: &[Uuid],
    ) -> Result<Vec<AgentCard>, DbError> {
        Self::cards_inner(conn, viewer, ids, true).await
    }

    /// [`Self::cards`], with the (capped, but per-agent) counts computed only
    /// when `with_counts`; otherwise they are zero and `find` fills them in for
    /// the cards it returns, so a 200-candidate pool never costs 200 counts.
    async fn cards_inner(
        conn: &mut PgConnection,
        viewer: &Viewer,
        ids: &[Uuid],
        with_counts: bool,
    ) -> Result<Vec<AgentCard>, DbError> {
        let mut seen = std::collections::HashSet::new();
        let ids: Vec<Uuid> = ids.iter().copied().filter(|id| seen.insert(*id)).collect();
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        if ids.len() > usize::try_from(CANDIDATE_POOL).unwrap_or(200) {
            return Err(DbError::InvalidData {
                reason: format!("at most {CANDIDATE_POOL} agents per card read"),
            });
        }

        // 1. The rows, and every evidence bit already narrowed IN SQL to what
        //    this caller may see (a hidden bit is computed as false/NULL, so
        //    it never reaches Rust as a distinguishable value). Migration
        //    309's `epigraph_agent_disclosure` decides, on the stamped
        //    session, whether the name (`named`) and the profile details
        //    (`details`: ORCID, ROR, an LLM model) may be shown. An UNNAMED
        //    human carries no human evidence either: registration, the
        //    reverse binding, roles and attachments are all withheld below,
        //    and its name is the `oauth:<client row id>` placeholder
        //    (migration 322), so its card reads as a nameless service
        //    principal's (operator ruling C7). The key the name evidence is
        //    tested against is a group author node's scoped name key
        //    (migration 405: its `public_key` is a random non-verifier, so the
        //    public node of the name keeps the name's key); the row is read
        //    under `agents_identity`, so only its group's members see it.
        let sql = format!(
            "SELECT a.id, CASE WHEN d_a.named THEN a.display_name \
                               ELSE public.epigraph_unnamed_agent_name(a.id) END AS display_name, \
                    a.created_at, COALESCE(a.scoped_name_key, a.public_key), \
                    COALESCE(a.agent_type = 'role', false) AS is_role_node, \
                    EXISTS (SELECT 1 FROM public.system_agents sa WHERE sa.agent_id = a.id) \
                        AS is_system, \
                    COALESCE(d_a.details AND a.properties ? 'llm_model', false) AS llm_model_visible, \
                    CASE WHEN d_a.details THEN a.orcid END AS orcid, \
                    CASE WHEN d_a.details THEN a.ror_id END AS ror_id, \
                    COALESCE(d_a.named AND ($3::bool OR ($2::uuid IS NOT NULL AND a.id = $2::uuid)) \
                      AND public.epigraph_is_human_operator(a.id), false) AS human_visible, \
                    CASE WHEN h.human IS DISTINCT FROM a.id THEN h.human END AS operator_human, \
                    COALESCE(d_a.named AND {bound_operator}, false) AS operates_bound_agent, \
                    d_a.named, \
                    u.ord \
               FROM unnest($1::uuid[]) WITH ORDINALITY AS u(id, ord) \
               JOIN agents a ON a.id = u.id \
              {disclosure} \
              CROSS JOIN LATERAL (SELECT {binding} AS human) h \
              ORDER BY u.ord",
            binding = operator_binding_sql("a.id"),
            bound_operator = bound_operator_sql("a.id"),
            disclosure = crate::repos::agent_disclosure::disclosure_lateral_sql("a"),
        );
        type Row = (
            Uuid,
            Option<String>,
            DateTime<Utc>,
            Vec<u8>,
            bool,
            bool,
            bool,
            Option<String>,
            Option<String>,
            bool,
            Option<Uuid>,
            bool,
            bool,
            i64,
        );
        let rows: Vec<Row> = sqlx::query_as(&sql)
            .bind(&ids)
            .bind(viewer.principal())
            .bind(viewer.bypass_bind())
            .fetch_all(&mut *conn)
            .await?;

        // 2. Disclosed roles (migration 198) and role attachments (269), for
        //    every carded agent at once.
        let roles = Self::disclosed_roles(conn, &ids).await?;
        let attachments = Self::disclosed_attachments(conn, &ids).await?;

        // 3. The bound humans' names, through the one disclosure reader: the
        //    id is always shown, the name only when the session may see it.
        let humans: Vec<Uuid> = rows.iter().filter_map(|r| r.10).collect();
        let human_names =
            crate::repos::agent_disclosure::AgentDisclosureRepository::names(conn, &humans).await?;

        // 4. Live identity links (migration 371), each only where its human is
        //    named to this session, and the names of their other sides.
        let links = IdentityLinks::read(conn, &ids).await?;

        // 5. Counts under the caller's viewer (a human's include its linked
        //    records' rows).
        let counts = if with_counts {
            Self::counts(conn, viewer, &ids).await?
        } else {
            HashMap::new()
        };

        let mut out = Vec::with_capacity(rows.len());
        for (
            id,
            display_name,
            created_at,
            public_key,
            is_role_node,
            is_system,
            llm_model_visible,
            orcid,
            ror_id,
            human_visible,
            operator_human,
            operates_bound_agent,
            named,
            _ord,
        ) in rows
        {
            // An unnamed human's roles and attachments are human evidence
            // (only registered people hold roles): withheld, as for an agent
            // that holds none.
            let roles = if named {
                roles.get(&id).cloned().unwrap_or_default()
            } else {
                Vec::new()
            };
            let mut evidence: Vec<&'static str> = Vec::new();
            if is_role_node {
                evidence.push("role_node");
            }
            if is_system {
                evidence.push("system_registry");
            }
            if human_visible {
                evidence.push("registered_human_operator");
            }
            if !roles.is_empty() {
                evidence.push("holds_disclosed_role");
            }
            if operates_bound_agent {
                evidence.push("operator_of_bound_agent");
            }
            if llm_model_visible {
                evidence.push("llm_model_on_profile");
            }
            if operator_human.is_some() {
                evidence.push("bound_to_visible_human");
            }
            let (name_key, orcid_key) =
                derived_key_evidence(&public_key, display_name.as_deref(), orcid.as_deref());
            if name_key {
                evidence.push("name_derived_key");
            }
            if orcid_key {
                evidence.push("orcid_derived_key");
            }
            let kind = kind_from_evidence(&evidence);
            out.push(AgentCard {
                id,
                display_name,
                kind,
                kind_evidence: evidence,
                roles,
                role_attachments: if named {
                    attachments.get(&id).cloned().unwrap_or_default()
                } else {
                    Vec::new()
                },
                orcid,
                ror_id,
                operator_human: operator_human.map(|h| AgentRef {
                    id: h,
                    display_name: human_names.get(&h).cloned().flatten(),
                }),
                linked_identities: links.of_human(id),
                linked_to: links.of_record(id),
                created_at,
                counts: counts.get(&id).copied().unwrap_or(CardCounts {
                    authored_papers: 0,
                    pending_authored_papers: 0,
                    asserted_claims: 0,
                    capped: false,
                }),
            });
        }
        Ok(out)
    }

    /// The author records live-linked to the human `id` (migration 371), as
    /// the card's `linked_identities` lists them: only when the session `conn`
    /// is stamped as may see the human named. Empty otherwise, and for any
    /// agent that is not a linked human.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if a read fails.
    pub async fn linked_identities(
        conn: &mut PgConnection,
        id: Uuid,
    ) -> Result<Vec<LinkedIdentity>, DbError> {
        Ok(IdentityLinks::read(conn, &[id]).await?.of_human(id))
    }

    /// One agent's card (`get_agent`), or `None` for an id with no agent.
    ///
    /// # Errors
    /// As [`Self::cards`].
    pub async fn card(
        conn: &mut PgConnection,
        viewer: &Viewer,
        id: Uuid,
    ) -> Result<Option<AgentCard>, DbError> {
        Ok(Self::cards(conn, viewer, &[id]).await?.into_iter().next())
    }

    /// What the document ingest needs to know about each of `ids` it may
    /// attach as an author: `agents` columns read under `agents_identity` on
    /// `conn` (every unscoped agent, and a group author node only for its
    /// group's members since migration 405, so this reveals nothing a caller
    /// could not read with `GET /api/v1/agents/:id`) and migration 148's
    /// registry, which the application role may read. `public_key` is the
    /// stored key, so a group author node's (a random one) never equals a
    /// name-derived key: the name-path comparison in the ingest is against
    /// the scope's own node, decided in the walk's transaction. Unknown ids are dropped; at most
    /// [`CANDIDATE_POOL`] ids.
    ///
    /// # Errors
    /// `DbError::InvalidData` for more than [`CANDIDATE_POOL`] ids;
    /// `DbError::QueryFailed` if the read fails.
    pub async fn author_nodes(
        conn: &mut PgConnection,
        ids: &[Uuid],
    ) -> Result<Vec<AuthorNode>, DbError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        if ids.len() > usize::try_from(CANDIDATE_POOL).unwrap_or(200) {
            return Err(DbError::InvalidData {
                reason: format!("at most {CANDIDATE_POOL} agent ids per call"),
            });
        }
        type Row = (Uuid, Option<String>, String, Vec<u8>, bool);
        // The name is OUTPUT (the ingest report's `display_name`), so it goes
        // through migration 309's disclosure on the ingest's stamped
        // transaction; the internal checks read no name.
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT a.id, CASE WHEN d.named THEN a.display_name \
                               ELSE public.epigraph_unnamed_agent_name(a.id) END, \
                    a.agent_type, a.public_key, \
                    EXISTS (SELECT 1 FROM system_agents s WHERE s.agent_id = a.id) \
               FROM agents a \
              CROSS JOIN LATERAL public.epigraph_agent_disclosure(a.id) d \
              WHERE a.id = ANY($1::uuid[])",
        )
        .bind(ids)
        .fetch_all(&mut *conn)
        .await?;
        let mut by_id: HashMap<Uuid, AuthorNode> = rows
            .into_iter()
            .map(|(id, display_name, agent_type, public_key, system)| {
                let has_reserved_key = <[u8; 32]>::try_from(public_key.as_slice())
                    .is_ok_and(|k| crate::is_reserved_author_key(&k));
                (
                    id,
                    AuthorNode {
                        id,
                        display_name,
                        is_role_node: agent_type == "role",
                        is_registered_system: system,
                        has_reserved_key,
                        public_key,
                    },
                )
            })
            .collect();
        Ok(ids.iter().filter_map(|id| by_id.remove(id)).collect())
    }

    /// For each `(name, attached)` pair, the agents OTHER than `attached`
    /// whose folded name equals the folded `name` (the matcher's `exact` tier,
    /// [`fold_sql`] on both sides, exactly as [`Self::match_by_name`] folds),
    /// excluding registered system identities, holders of a system role's
    /// legacy key and role nodes (none can author), oldest first, at most
    /// `limit` per pair; and how many there are in all (so the caller knows
    /// when the list is cut).
    ///
    /// What the document ingest reports as an author's `candidates` when it
    /// attaches the name-derived node and will not choose among the others.
    /// One statement for the whole author list, so the folded name of each
    /// agent is computed once per document rather than once per author
    /// (MEASURED, 7,600 agents, debug build: a 50-author document spent ~12 s
    /// in a per-author matcher call). The matches carry id, `display_name`
    /// and `created_at`; the ORCID / ROR tiers never apply. A match whose
    /// name the session may not see (an unnamed human, migration 309's
    /// `epigraph_human_named_to_viewer`) is dropped BEFORE it is ranked or
    /// counted, so the total and the cut never reveal it, and such a human
    /// matches under its `oauth:<client row id>` placeholder instead, as a
    /// nameless service principal does (operator ruling C7): the result
    /// depends on the session `conn` is stamped as (the ingest's stamped
    /// transaction), and an unstamped call sees only what an outsider sees.
    /// The equal-name join is MATERIALIZED so the predicate runs once per
    /// match, never once per agent.
    ///
    /// # Errors
    /// `DbError::InvalidData` when `names` and `attached` differ in length;
    /// `DbError::QueryFailed` if the read fails.
    pub async fn exact_name_candidates(
        conn: &mut PgConnection,
        names: &[String],
        attached: &[Uuid],
        limit: i64,
    ) -> Result<Vec<(Vec<AgentNameMatch>, i64)>, DbError> {
        if names.len() != attached.len() {
            return Err(DbError::InvalidData {
                reason: "one attached id per name".to_string(),
            });
        }
        if names.is_empty() {
            return Ok(Vec::new());
        }
        // A system role's legacy key is unique in `agents`, so at most one row
        // per role can hold one: fetch that many extra and drop them below
        // (`is_reserved_author_key`), keeping `limit` and the total exact.
        let slack =
            i64::try_from(crate::repos::system_agent::SystemAgentRole::ALL.len()).unwrap_or(1);
        let sql = format!(
            "WITH q AS ( \
                 SELECT u.ord, {fold_q} AS f, u.attached \
                   FROM unnest($1::text[], $2::uuid[]) WITH ORDINALITY AS u(name, attached, ord) \
             ), c AS ( \
                 SELECT a.id, a.display_name, a.created_at, a.public_key, {fold_name} AS fname, \
                        false AS alt \
                   FROM agents a \
                  WHERE a.agent_type <> 'role' \
                    AND NOT EXISTS (SELECT 1 FROM system_agents s WHERE s.agent_id = a.id) \
                 UNION ALL \
                 SELECT p.id, p.display_name, a.created_at, a.public_key, \
                        {fold_placeholder} AS fname, true AS alt \
                   FROM ({placeholders}) p JOIN agents a ON a.id = p.id \
                  WHERE p.display_name IS NOT NULL AND a.agent_type <> 'role' \
                    AND NOT EXISTS (SELECT 1 FROM system_agents s WHERE s.agent_id = a.id) \
             ), j AS MATERIALIZED ( \
                 SELECT q.ord, c.id, c.display_name, c.created_at, c.public_key, c.alt \
                   FROM q JOIN c ON c.fname = q.f \
                  WHERE q.f <> '' AND c.id <> q.attached \
             ), m AS ( \
                 SELECT j.ord, j.id, j.display_name, j.created_at, j.public_key, \
                        pg_catalog.row_number() OVER (PARTITION BY j.ord \
                                                      ORDER BY j.created_at, j.id) AS rn, \
                        pg_catalog.count(*) OVER (PARTITION BY j.ord) AS n \
                   FROM j \
                  WHERE public.epigraph_human_named_to_viewer(j.id) <> j.alt \
             ) \
             SELECT ord, id, display_name, created_at, public_key, n FROM m \
              WHERE rn <= $3 + $4 ORDER BY ord, rn",
            fold_q = fold_sql("u.name"),
            fold_name = fold_sql("a.display_name"),
            fold_placeholder = fold_sql("p.display_name"),
            placeholders = UNNAMED_PLACEHOLDER_ROWS_SQL,
        );
        type Row = (i64, Uuid, Option<String>, DateTime<Utc>, Vec<u8>, i64);
        let limit = limit.max(1);
        let rows: Vec<Row> = sqlx::query_as(&sql)
            .bind(names)
            .bind(attached)
            .bind(limit)
            .bind(slack)
            .fetch_all(&mut *conn)
            .await?;
        let keep = usize::try_from(limit).unwrap_or(usize::MAX);
        let mut out: Vec<(Vec<AgentNameMatch>, i64)> =
            (0..names.len()).map(|_| (Vec::new(), 0)).collect();
        let mut counted = vec![false; names.len()];
        for (ord, agent_id, display_name, created_at, public_key, n) in rows {
            let Some(i) = usize::try_from(ord - 1).ok().filter(|i| *i < out.len()) else {
                continue;
            };
            let slot = &mut out[i];
            if !counted[i] {
                counted[i] = true;
                slot.1 = n;
            }
            if <[u8; 32]>::try_from(public_key.as_slice())
                .is_ok_and(|k| crate::is_reserved_author_key(&k))
            {
                slot.1 -= 1;
                continue;
            }
            if slot.0.len() < keep {
                slot.0.push(AgentNameMatch {
                    agent_id,
                    display_name,
                    tier: MatchTier::Exact,
                    score: 1.0,
                    created_at,
                });
            }
        }
        Ok(out)
    }

    /// For each of `names`, in order: which of the agents `among` carry that
    /// exact (folded) name, the tier [`Self::exact_name_candidates`] lists,
    /// as author nodes of `scope` (`None`: the public ones; a group: its own
    /// and the public ones, migration 405).
    ///
    /// For the document ingest's name path, which passes the author nodes the
    /// document ALREADY credits by name (backlog def105f5). Left out: role
    /// nodes, system identities, an agent the stamped session may not name
    /// (migration 309), and an agent some OAuth client signs in as.
    ///
    /// A `display_name` can be chosen at registration and changed later; a
    /// key cannot. So a node matches only while its name is the one its own
    /// key derives from (`public_key`, or a group node's `scoped_name_key`):
    /// a node registered or renamed under another name matches nothing. A
    /// node under any other key (an ORCID's, say) is not matched either.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the read fails.
    pub async fn author_nodes_named_among(
        conn: &mut PgConnection,
        names: &[String],
        among: &[Uuid],
        scope: Option<Uuid>,
    ) -> Result<Vec<Vec<Uuid>>, DbError> {
        let mut out: Vec<Vec<Uuid>> = vec![Vec::new(); names.len()];
        if names.is_empty() || among.is_empty() {
            return Ok(out);
        }
        let sql = format!(
            "WITH q AS ( \
                 SELECT u.ord, {fold_q} AS f \
                   FROM unnest($1::text[]) WITH ORDINALITY AS u(name, ord) \
             ), c AS MATERIALIZED ( \
                 SELECT a.id, a.public_key, a.display_name, \
                        COALESCE(a.scoped_name_key, a.public_key) AS name_key, \
                        {fold_name} AS f \
                   FROM agents a \
                  WHERE a.id = ANY($2::uuid[]) AND a.agent_type <> 'role' \
                    AND (a.scope_group_id IS NULL OR a.scope_group_id = $3::uuid) \
                    AND NOT EXISTS (SELECT 1 FROM system_agents s WHERE s.agent_id = a.id) \
                    AND NOT EXISTS (SELECT 1 FROM oauth_clients o WHERE o.agent_id = a.id) \
                    AND public.epigraph_human_named_to_viewer(a.id) \
             ) \
             SELECT q.ord, c.id, c.public_key, c.name_key, c.display_name \
               FROM q JOIN c ON c.f = q.f \
              WHERE q.f <> '' ORDER BY q.ord, c.id",
            fold_q = fold_sql("u.name"),
            fold_name = fold_sql("a.display_name"),
        );
        type Row = (i64, Uuid, Vec<u8>, Vec<u8>, Option<String>);
        let rows: Vec<Row> = sqlx::query_as(&sql)
            .bind(names)
            .bind(among)
            .bind(scope)
            .fetch_all(&mut *conn)
            .await?;
        for (ord, id, public_key, name_key, display_name) in rows {
            if !derived_key_evidence(&name_key, display_name.as_deref(), None).0 {
                continue;
            }
            let reserved = <[u8; 32]>::try_from(public_key.as_slice())
                .is_ok_and(|k| crate::is_reserved_author_key(&k));
            if let (Some(slot), false) = (
                usize::try_from(ord - 1).ok().and_then(|i| out.get_mut(i)),
                reserved,
            ) {
                slot.push(id);
            }
        }
        Ok(out)
    }

    /// `find_agent`: rank name matches, card them, filter, cut to the limit.
    ///
    /// # Errors
    /// As [`Self::match_by_name`] and [`Self::cards`].
    pub async fn find(
        conn: &mut PgConnection,
        viewer: &Viewer,
        query: &FindAgentQuery,
    ) -> Result<FindAgentResult, DbError> {
        // One more than the pool, to tell "exactly the pool" from "more".
        let mut matches = Self::match_ranked(conn, &query.name, CANDIDATE_POOL + 1).await?;
        let pool = usize::try_from(CANDIDATE_POOL).unwrap_or(200);
        let candidates_truncated = matches.len() > pool;
        matches.truncate(pool);
        let ids: Vec<Uuid> = matches.iter().map(|m| m.agent_id).collect();
        // Cards WITHOUT counts for the whole pool (counts never filter), then
        // counts for the survivors only.
        let cards = Self::cards_inner(conn, viewer, &ids, false).await?;
        let by_id: HashMap<Uuid, &AgentNameMatch> =
            matches.iter().map(|m| (m.agent_id, m)).collect();
        // A live-linked author record (migration 371) the session may see the
        // link of is FOLDED into its human: one card, the human's, at the
        // record's rank, listing the record in `linked_identities`. The record
        // is still its own card by id (`card`). A record folds only into a
        // human card the `kind` / `role` filters keep; otherwise its own card
        // stays and is filtered as itself (so `kind = ingest_author` still
        // answers the record).
        let passes = |c: &AgentCard| {
            query.kind.is_none_or(|k| c.kind == k)
                && query
                    .role
                    .as_deref()
                    .is_none_or(|r| c.roles.iter().any(|cr| cr.role == r))
        };
        let cards = Self::fold_linked(conn, viewer, cards, &passes).await?;
        let limit = usize::try_from(query.limit).unwrap_or(1);
        let mut results: Vec<AgentSearchHit> = cards
            .into_iter()
            .filter(|(c, _)| passes(c))
            .take(limit)
            .filter_map(|(card, matched)| {
                by_id.get(&matched).map(|m| AgentSearchHit {
                    tier: m.tier,
                    score: m.score,
                    card,
                })
            })
            .collect();
        let survivors: Vec<Uuid> = results.iter().map(|h| h.card.id).collect();
        if !survivors.is_empty() {
            let counts = Self::counts(conn, viewer, &survivors).await?;
            for hit in &mut results {
                if let Some(c) = counts.get(&hit.card.id) {
                    hit.card.counts = *c;
                }
            }
        }
        Ok(FindAgentResult {
            results,
            candidates_truncated,
        })
    }

    /// `find`'s fold: each card paired with the matched id it ranks by. A card
    /// of a live-linked author record whose link the session may see
    /// (`linked_to`) is replaced by its human's card (read here when the human
    /// did not match itself), keeping the record's rank, when `keep` keeps
    /// the human's card (else the record's own card stays); a card already
    /// listed is listed once, at its best rank.
    async fn fold_linked(
        conn: &mut PgConnection,
        viewer: &Viewer,
        cards: Vec<AgentCard>,
        keep: &(dyn Fn(&AgentCard) -> bool + Sync),
    ) -> Result<Vec<(AgentCard, Uuid)>, DbError> {
        let present: std::collections::HashSet<Uuid> = cards.iter().map(|c| c.id).collect();
        let mut missing: Vec<Uuid> = Vec::new();
        for c in &cards {
            if let Some(h) = &c.linked_to {
                if !present.contains(&h.agent_id) && !missing.contains(&h.agent_id) {
                    missing.push(h.agent_id);
                }
            }
        }
        let mut humans: HashMap<Uuid, AgentCard> = HashMap::new();
        for chunk in missing.chunks(usize::try_from(CANDIDATE_POOL).unwrap_or(200)) {
            for c in Self::cards_inner(conn, viewer, chunk, false).await? {
                humans.insert(c.id, c);
            }
        }
        let by_id: HashMap<Uuid, AgentCard> = cards.iter().map(|c| (c.id, c.clone())).collect();
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::with_capacity(cards.len());
        for c in cards {
            let matched = c.id;
            let target = c.linked_to.as_ref().map(|h| h.agent_id);
            // The human's card, when it was read and the filters keep it;
            // otherwise (unread, or filtered out) the record's own card.
            let folded =
                target.filter(|t| by_id.get(t).or_else(|| humans.get(t)).is_some_and(keep));
            let card = folded
                .and_then(|t| by_id.get(&t).or_else(|| humans.get(&t)).cloned())
                .unwrap_or(c);
            if !seen.insert(card.id) {
                continue;
            }
            out.push((card, matched));
        }
        Ok(out)
    }

    /// Migration 198's disclosed role assignments of `ids`, by agent.
    async fn disclosed_roles(
        conn: &mut PgConnection,
        ids: &[Uuid],
    ) -> Result<HashMap<Uuid, Vec<CardRole>>, DbError> {
        type RoleRow = (Uuid, String, DateTime<Utc>, Option<DateTime<Utc>>);
        let rows: Vec<RoleRow> = sqlx::query_as(
            "SELECT agent_id, role, valid_from, valid_to \
               FROM public.epigraph_disclosed_role_assignments($1::uuid[])",
        )
        .bind(ids)
        .fetch_all(&mut *conn)
        .await?;
        let mut out: HashMap<Uuid, Vec<CardRole>> = HashMap::new();
        for (agent, role, valid_from, valid_to) in rows {
            out.entry(agent).or_default().push(CardRole {
                role,
                valid_from,
                valid_to,
            });
        }
        Ok(out)
    }

    /// Migration 269's disclosed role attachments of `ids`, by agent. The
    /// definer decides on the SESSION (the stamped principal, its human arm,
    /// a privileged session); it confers nothing.
    async fn disclosed_attachments(
        conn: &mut PgConnection,
        ids: &[Uuid],
    ) -> Result<HashMap<Uuid, Vec<CardRole>>, DbError> {
        type RoleRow = (Uuid, String, DateTime<Utc>, Option<DateTime<Utc>>);
        let rows: Vec<RoleRow> = sqlx::query_as(
            "SELECT agent_id, role, valid_from, valid_to \
               FROM public.epigraph_disclosed_role_attachments($1::uuid[])",
        )
        .bind(ids)
        .fetch_all(&mut *conn)
        .await?;
        let mut out: HashMap<Uuid, Vec<CardRole>> = HashMap::new();
        for (agent, role, valid_from, valid_to) in rows {
            out.entry(agent).or_default().push(CardRole {
                role,
                valid_from,
                valid_to,
            });
        }
        Ok(out)
    }

    /// Visible authored papers (not awaiting countersignature, and pending
    /// apart) and asserted claims of each of `ids`, capped. See
    /// [`CardCounts`] for what counts.
    async fn counts(
        conn: &mut PgConnection,
        viewer: &Viewer,
        ids: &[Uuid],
    ) -> Result<HashMap<Uuid, CardCounts>, DbError> {
        // Each card counts its own rows and, for a human, the rows of every
        // author record live-linked to it whose link this session may see
        // (migration 371): `(card, member)` pairs, each paper and claim still
        // counted once per card, every row still under the caller's viewer.
        let links = IdentityLinks::read(conn, ids).await?;
        let mut cards: Vec<Uuid> = Vec::with_capacity(ids.len());
        let mut members: Vec<Uuid> = Vec::with_capacity(ids.len());
        for id in ids {
            cards.push(*id);
            members.push(*id);
            for l in links.of_human(*id) {
                cards.push(*id);
                members.push(l.agent_id);
            }
        }
        let in_force = |alias: &str| EDGE_IN_FORCE.replace("e.", &format!("{alias}."));
        let sql = viewer.splice(
            &format!(
                r"
            SELECT u.id,
                   (SELECT count(*) FROM (
                        SELECT DISTINCT e.target_id FROM edges e
                         WHERE e.source_id = ANY(u.members) AND e.source_type = 'agent'
                           AND e.relationship = 'authored' AND e.target_type = 'paper'
                           AND {in_force_e} AND NOT {pending_e} AND {ingest_e}
                           /* {{EDGE_VISIBILITY:e}} */
                         LIMIT $2) p) AS papers,
                   (SELECT count(*) FROM (
                        SELECT DISTINCT ep.target_id FROM edges ep
                         WHERE ep.source_id = ANY(u.members) AND ep.source_type = 'agent'
                           AND ep.relationship = 'authored' AND ep.target_type = 'paper'
                           AND {in_force_ep} AND {pending_ep} AND {ingest_ep}
                           AND NOT EXISTS (
                               SELECT 1 FROM edges eo
                                WHERE eo.source_id = ANY(u.members) AND eo.source_type = 'agent'
                                  AND eo.relationship = 'authored' AND eo.target_type = 'paper'
                                  AND eo.target_id = ep.target_id
                                  AND {in_force_eo} AND NOT {pending_eo} AND {ingest_eo}
                                  /* {{EDGE_VISIBILITY:eo}} */)
                           /* {{EDGE_VISIBILITY:ep}} */
                         LIMIT $2) pp) AS pending_papers,
                   (SELECT count(*) FROM (
                        (SELECT c.id FROM claims c
                          WHERE c.agent_id = ANY(u.members)
                            /* {{VISIBILITY:c}} */
                          LIMIT $2)
                        UNION
                        (SELECT DISTINCT c2.id FROM edges e2
                           JOIN claims c2 ON c2.id = e2.target_id
                          WHERE e2.source_id = ANY(u.members) AND e2.source_type = 'agent'
                            AND e2.relationship = 'asserts' AND e2.target_type = 'claim'
                            AND {in_force_e2} AND {ingest_e2}
                            AND EXISTS (
                                SELECT 1 FROM edges ea
                                  JOIN edges pa ON pa.source_id = ea.target_id
                                 WHERE ea.source_id = e2.source_id AND ea.source_type = 'agent'
                                   AND ea.relationship = 'authored' AND ea.target_type = 'paper'
                                   AND {in_force_ea} AND NOT {pending_ea} AND {ingest_ea}
                                   AND pa.source_type = 'paper' AND pa.relationship = 'asserts'
                                   AND pa.target_type = 'claim' AND pa.target_id = c2.id
                                   AND {in_force_pa} AND {ingest_pa}
                                   AND {same_e2_ea} AND {same_pa_ea}
                                   /* {{EDGE_VISIBILITY:ea}} */
                                   /* {{EDGE_VISIBILITY:pa}} */)
                            /* {{EDGE_VISIBILITY:e2}} */
                            /* {{VISIBILITY:c2}} */
                          LIMIT $2)) k) AS claims
              FROM (SELECT m.card AS id, pg_catalog.array_agg(m.member) AS members
                      FROM unnest($1::uuid[], $3::uuid[]) AS m(card, member)
                     GROUP BY m.card) u
            ",
                in_force_e = EDGE_IN_FORCE,
                pending_e = authorship_pending_sql("e"),
                in_force_ep = in_force("ep"),
                pending_ep = authorship_pending_sql("ep"),
                in_force_eo = in_force("eo"),
                pending_eo = authorship_pending_sql("eo"),
                ingest_eo = ingest_written_edge_sql("eo"),
                in_force_e2 = in_force("e2"),
                in_force_ea = in_force("ea"),
                pending_ea = authorship_pending_sql("ea"),
                in_force_pa = in_force("pa"),
                ingest_e = ingest_written_edge_sql("e"),
                ingest_ep = ingest_written_edge_sql("ep"),
                ingest_e2 = ingest_written_edge_sql("e2"),
                ingest_ea = ingest_written_edge_sql("ea"),
                ingest_pa = ingest_written_edge_sql("pa"),
                same_e2_ea = same_ingest_sql("e2", "ea"),
                same_pa_ea = same_ingest_sql("pa", "ea"),
            ),
            4,
        );
        let mut q = sqlx::query_as::<_, (Uuid, i64, i64, i64)>(&sql)
            .bind(&cards)
            .bind(COUNT_CAP + 1)
            .bind(&members);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows = q.fetch_all(&mut *conn).await?;
        Ok(rows
            .into_iter()
            .map(|(id, papers, pending, claims)| {
                let capped = papers > COUNT_CAP || pending > COUNT_CAP || claims > COUNT_CAP;
                (
                    id,
                    CardCounts {
                        authored_papers: papers.min(COUNT_CAP),
                        pending_authored_papers: pending.min(COUNT_CAP),
                        asserted_claims: claims.min(COUNT_CAP),
                        capped,
                    },
                )
            })
            .collect())
    }
}

/// The live identity links (migration 371) of a set of agents, as one session
/// may see them, with the display name of each side.
struct IdentityLinks {
    /// human -> its linked records.
    by_human: HashMap<Uuid, Vec<LinkedIdentity>>,
    /// record -> its human.
    by_record: HashMap<Uuid, LinkedIdentity>,
}

impl IdentityLinks {
    /// The links with either side in `ids`, through the session-scoped reader
    /// (a link whose human the session may not see named is withheld), and the
    /// names of both sides through migration 309's disclosure.
    ///
    /// A link with a side the session cannot READ is withheld too: 371's
    /// reader gates on the human alone, and since migration 405 an ingest
    /// side may be a group's author node, which `agents_identity` hides from
    /// a non-member. Showing its id on the human's card would tell a stranger
    /// that some group holds a record of this person. [`AgentDisclosureRepository::names`]
    /// reads `agents` under row security on `conn`, so a side it omits is one
    /// the session cannot read.
    ///
    /// [`AgentDisclosureRepository::names`]: crate::repos::agent_disclosure::AgentDisclosureRepository::names
    async fn read(conn: &mut PgConnection, ids: &[Uuid]) -> Result<Self, DbError> {
        let links =
            crate::repos::agent::AgentIdentityLinkRepository::live_links_conn(conn, ids).await?;
        let mut sides: Vec<Uuid> = links
            .iter()
            .flat_map(|l| [l.ingest_agent_id, l.human_agent_id])
            .collect();
        sides.sort_unstable();
        sides.dedup();
        let names =
            crate::repos::agent_disclosure::AgentDisclosureRepository::names(conn, &sides).await?;
        let name = |id: &Uuid| names.get(id).cloned().flatten();
        let mut by_human: HashMap<Uuid, Vec<LinkedIdentity>> = HashMap::new();
        let mut by_record = HashMap::new();
        for l in links {
            if !(names.contains_key(&l.ingest_agent_id) && names.contains_key(&l.human_agent_id)) {
                continue;
            }
            by_human
                .entry(l.human_agent_id)
                .or_default()
                .push(LinkedIdentity {
                    agent_id: l.ingest_agent_id,
                    display_name: name(&l.ingest_agent_id),
                    link_id: l.link_id,
                });
            by_record.insert(
                l.ingest_agent_id,
                LinkedIdentity {
                    agent_id: l.human_agent_id,
                    display_name: name(&l.human_agent_id),
                    link_id: l.link_id,
                },
            );
        }
        Ok(Self {
            by_human,
            by_record,
        })
    }

    fn of_human(&self, id: Uuid) -> Vec<LinkedIdentity> {
        self.by_human.get(&id).cloned().unwrap_or_default()
    }

    fn of_record(&self, id: Uuid) -> Option<LinkedIdentity> {
        self.by_record.get(&id).cloned()
    }
}

/// Is `public_key` the deterministic author key the document ingest derives
/// (`did_key_for_author`) from this name, or from this (visible) ORCID?
///
/// Also read by `AgentRepository::ensure_for_client`, which refuses to adopt
/// such a row as an OAuth agent client's principal: its private half is
/// computable from the name or ORCID.
pub(crate) fn derived_key_evidence(
    public_key: &[u8],
    name: Option<&str>,
    orcid: Option<&str>,
) -> (bool, bool) {
    let by_name = name.is_some_and(|n| {
        !n.trim().is_empty()
            && epigraph_crypto::did_key::did_key_for_author(None, n)
                .1
                .as_slice()
                == public_key
    });
    let by_orcid = orcid.is_some_and(|o| {
        !o.trim().is_empty()
            && epigraph_crypto::did_key::did_key_for_author(Some(o), "")
                .1
                .as_slice()
                == public_key
    });
    (by_name, by_orcid)
}

/// The winning kind, by precedence over the visible evidence.
fn kind_from_evidence(evidence: &[&str]) -> AgentKind {
    let has = |e: &str| evidence.contains(&e);
    if has("role_node") {
        AgentKind::Role
    } else if has("system_registry") {
        AgentKind::System
    } else if has("registered_human_operator")
        || has("holds_disclosed_role")
        || has("operator_of_bound_agent")
    {
        AgentKind::Human
    } else if has("llm_model_on_profile") {
        AgentKind::LlmAgent
    } else if has("name_derived_key") || has("orcid_derived_key") {
        // An ingest author node bound to its human (a legacy author) is
        // still an ingest author: the binding says whose it is, not what.
        AgentKind::IngestAuthor
    } else if has("bound_to_visible_human") {
        AgentKind::LlmAgent
    } else {
        AgentKind::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_precedence_and_fallthrough() {
        assert_eq!(kind_from_evidence(&[]), AgentKind::Unknown);
        assert_eq!(
            kind_from_evidence(&["name_derived_key"]),
            AgentKind::IngestAuthor
        );
        // A legacy author node bound to its human is still an ingest author;
        // only a model on its profile makes it an LLM agent.
        assert_eq!(
            kind_from_evidence(&["bound_to_visible_human", "name_derived_key"]),
            AgentKind::IngestAuthor
        );
        assert_eq!(
            kind_from_evidence(&["llm_model_on_profile", "orcid_derived_key"]),
            AgentKind::LlmAgent
        );
        assert_eq!(
            kind_from_evidence(&["bound_to_visible_human"]),
            AgentKind::LlmAgent
        );
        assert_eq!(
            kind_from_evidence(&["holds_disclosed_role"]),
            AgentKind::Human
        );
        assert_eq!(
            kind_from_evidence(&["operator_of_bound_agent"]),
            AgentKind::Human
        );
        assert_eq!(
            kind_from_evidence(&["system_registry", "registered_human_operator"]),
            AgentKind::System
        );
        assert_eq!(kind_from_evidence(&["role_node"]), AgentKind::Role);
    }

    #[test]
    fn the_ingest_author_key_is_recognised_by_name_only_when_it_is_that_name() {
        let (_, k) = epigraph_crypto::did_key::did_key_for_author(None, "Wren Halloway");
        assert_eq!(
            derived_key_evidence(&k, Some("Wren Halloway"), None),
            (true, false)
        );
        assert_eq!(
            derived_key_evidence(&k, Some("Wren Hallowey"), None),
            (false, false)
        );
        assert_eq!(
            derived_key_evidence(&[7u8; 32], Some("Wren Halloway"), None),
            (false, false)
        );
    }

    #[test]
    fn query_validation() {
        assert!(FindAgentQuery::new("a", None, None, None).is_err());
        assert!(FindAgentQuery::new(&"x".repeat(201), None, None, None).is_err());
        assert!(FindAgentQuery::new("ab", Some("wizard"), None, None).is_err());
        assert!(FindAgentQuery::new("ab", None, Some("  "), None).is_err());
        let q = FindAgentQuery::new(" ab ", Some("LLM-agent"), Some("NDI-Member"), Some(999))
            .expect("valid");
        assert_eq!(q.name, "ab");
        assert_eq!(q.kind, Some(AgentKind::LlmAgent));
        assert_eq!(q.role.as_deref(), Some("role:ndi-member"));
        assert_eq!(q.limit, FIND_AGENT_MAX_LIMIT);
        assert_eq!(
            FindAgentQuery::new("ab", None, None, Some(0))
                .expect("valid")
                .limit,
            1
        );
    }

    /// The document ingest writes these keys on an `authored` edge; a
    /// spelling drift on either side would silently count every pending
    /// authorship as the person's.
    #[test]
    fn the_pending_authorship_contract_is_pinned() {
        assert_eq!(AUTHORSHIP_PENDING_PROPERTY, "pending_countersign");
        assert_eq!(AUTHORSHIP_INGESTED_BY_PROPERTY, "ingested_by");
        let s = authorship_pending_sql("ea");
        assert!(
            s.contains("COALESCE(ea.properties ->> 'pending_countersign', 'false') = 'true'"),
            "{s}"
        );
        assert!(s.contains("epigraph:countersigned_by:"), "{s}");
    }

    #[test]
    fn the_d4_gate_fills_every_placeholder() {
        let g = d4_operator_gate("a.id", 2, 4);
        assert_eq!(
            g,
            "($4::bool OR ($2::uuid IS NOT NULL AND public.epigraph_human_of(a.id, false) = $2::uuid))"
        );
    }
}
