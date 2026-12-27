//! The Rulings Docket write core (backlog f717ae8c, wave W03): an operator's
//! ruling on a docket item, and the item's dossier, each written as a claim
//! owned by the operators' TEAM group.
//!
//! The contract (claim shapes, labels, edges, ownership, the gate and its
//! order, idempotence) is documented on the HTTP routes that run it,
//! `epigraph-api` `routes/rulings_record.rs`; this module is its one
//! implementation, run by those routes and by the MCP docket tools.
//!
//! A front end:
//!
//! 1. validates the request ([`validate_ruling`], [`dossier_from_input`],
//!    [`normalize_ruled_at`]);
//! 2. runs [`gate`] on a read stamped with the caller's viewer, which
//!    answers the D-V3 team-write grant to stamp into the write;
//! 3. opens ONE transaction stamped from the caller (with that grant) and
//!    runs [`record_ruling_on`] or [`put_dossier_on`], which re-check the item
//!    on it, write the claim, its label and properties, the item edge and the
//!    `AUTHORED` edge;
//! 4. commits.
//!
//! The row's key and the edges' attestation are the front end's signer
//! (`attest`): the API's edge signer, or the MCP server's own signer.

use chrono::{DateTime, SecondsFormat, Utc};
use epigraph_core::{AgentId, Claim, ClaimId, TruthValue};
use epigraph_db::repos::EdgeSigningKey;
use epigraph_db::visibility::Viewer;
use epigraph_db::{
    CandidateStateRepository, ClaimRepository, DbError, EdgeRepository, GroupRepository,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use uuid::Uuid;

use epigraph_db::repos::rulings_docket::{RulingsDocketRepository, DOCKET_LABEL};

use super::{DocketError, DOCKET_LABELS};

/// The label every ruling claim carries.
pub const OPERATOR_RULING_LABEL: &str = "operator-ruling";
/// The label every dossier claim carries.
pub const RULING_DOSSIER_LABEL: &str = "ruling-dossier";
/// `item -RESOLVED_BY-> ruling`.
pub const RESOLVED_BY: &str = "RESOLVED_BY";
/// `item -relates_to-> dossier`.
pub const RELATES_TO: &str = "relates_to";
/// `legacy ruling claim -derived_from-> ruling`: origin to descendant
/// (`source_id` = the older claim), the direction lowercase `derived_from` is
/// read in by `LineageRepository`'s ancestor walk, the PROV-O export
/// (`ruling prov:wasDerivedFrom legacy`) and its `directional_support` factor.
/// (Uppercase `DERIVED_FROM` is the other spelling, descendant to origin.)
pub const DERIVED_FROM: &str = "derived_from";

/// The longest `choice`, in characters.
pub const MAX_CHOICE_CHARS: usize = 200;
/// The longest `option_label`, in characters.
pub const MAX_OPTION_LABEL_CHARS: usize = 200;
/// The most `legacy_claim_ids` one ruling names.
pub const MAX_LEGACY_CLAIM_IDS: usize = 20;
/// The longest `note`, in bytes.
pub const MAX_NOTE_BYTES: usize = 20_000;

/// How far ahead of the server clock a `ruled_at` may lie (clock skew). A
/// later one is refused: currency orders by `ruled_at`, so a far-future time
/// would pin a ruling as the item's current one against every later ruling.
pub const MAX_RULED_AT_SKEW_SECS: i64 = 300;

/// A personal group's `did_key` prefix (`did:epigraph:personal:<agent>`).
const PERSONAL_DID_PREFIX: &str = "did:epigraph:personal:";

/// The labels of a decision item an agent files with its dossier
/// ([`file_item_on`]): a backlog item, and a docket item by `decision` AND
/// `backlog` together (term 2 of the docket predicate,
/// `epigraph_db::repos::rulings_docket::item_predicate`).
pub const DECISION_ITEM_LABELS: [&str; 2] = ["backlog", "decision"];

/// The longest decision item text, in bytes.
pub const MAX_ITEM_BYTES: usize = 20_000;

/// The most evidence ids one decision dossier names.
pub const MAX_EVIDENCE_IDS: usize = 50;

/// The truth value a ruling or dossier claim is stored with: they are records
/// of an operator act, not assertions competing for belief.
const RECORD_TRUTH: f64 = 0.5;

// =============================================================================
// WIRE TYPES
// =============================================================================

/// A ruling request (`POST /api/v1/rulings/docket/:item_id/ruling`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordRulingRequest {
    /// The TEAM group that owns the ruling.
    pub group_id: Uuid,
    /// The option chosen (1..=200 characters). The literal `moot` makes the
    /// item moot.
    pub choice: String,
    /// The operator's note (0..=20000 bytes).
    #[serde(default)]
    pub note: String,
    /// When the ruling was made (RFC 3339). Defaults to now; an import passes
    /// the historical time.
    #[serde(default)]
    pub ruled_at: Option<String>,
    /// The chosen option's label as the operator saw it (0..=200
    /// characters), so the choice still reads right after the dossier is
    /// replaced. Stored in `properties.ruling` only, never in the content, so
    /// it does not change which ruling a re-submit matches. Blank is absent.
    #[serde(default)]
    pub option_label: Option<String>,
    /// Earlier claims that recorded this same decision (legacy ruling claims
    /// filed before the docket), at most [`MAX_LEGACY_CLAIM_IDS`], distinct,
    /// each readable by the caller. Each is linked `legacy -derived_from->
    /// ruling`, in the ruling's own transaction; a re-submit adds the links an
    /// existing ruling lacks. Default none.
    #[serde(default)]
    pub legacy_claim_ids: Vec<Uuid>,
}

/// A ruling, as the write path returns it (contract (f)).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Ruling {
    pub claim_id: Uuid,
    pub item_id: Uuid,
    pub choice: String,
    pub note: String,
    pub ruled_at: String,
    /// The chosen option's label, when the ruling was recorded with one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub option_label: Option<String>,
    pub author_agent_id: Uuid,
    pub owner_group_id: Uuid,
    pub created_at: DateTime<Utc>,
    /// Whether this is the item's CURRENT ruling: the newest current
    /// `operator-ruling` claim linked to the item, by `ruled_at` (else
    /// `created_at`), ties by the larger id.
    pub is_current: bool,
}

/// The ruling write's answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordRulingResponse {
    pub ruling: Ruling,
    pub was_created: bool,
}

/// One option of a dossier.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DossierOption {
    /// A short key the recommendation and the ruling name (`a`, `b`, ...).
    pub key: String,
    /// The option in a few words.
    pub label: String,
    /// What follows if it is chosen.
    pub consequence: String,
    /// What it costs to carry out.
    pub effort: String,
    /// The work it starts.
    pub follow_up: String,
}

/// A dossier's recommendation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DossierRecommendation {
    /// The `key` of the recommended option.
    pub option_key: String,
    /// Why it is recommended.
    pub rationale: String,
}

/// The kinds of evidence a dossier's context entry can cite.
pub const CONTEXT_KINDS: [&str; 5] = ["graph", "code", "doc", "pr", "arch_review"];
/// Most characters in a dossier's `stakes`.
pub const MAX_STAKES_CHARS: usize = 4_000;
/// Most entries in a dossier's `context`.
pub const MAX_CONTEXT_ENTRIES: usize = 20;
/// Most characters in a context entry's `excerpt`.
pub const MAX_CONTEXT_EXCERPT_CHARS: usize = 2_000;
/// Most characters in a context entry's `ref`, `title` or `why`.
pub const MAX_CONTEXT_FIELD_CHARS: usize = 500;

/// One piece of evidence a dossier cites: a graph claim, code, a document,
/// a pull request or an architecture review.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DossierContext {
    /// One of `graph`, `code`, `doc`, `pr`, `arch_review`.
    pub kind: String,
    /// Where the evidence is: a path, a pull request, a claim id.
    #[serde(rename = "ref")]
    pub reference: String,
    /// The evidence in a few words.
    pub title: String,
    /// The passage that matters (may be blank).
    #[serde(default)]
    pub excerpt: String,
    /// Why it bears on the decision (may be blank).
    #[serde(default)]
    pub why: String,
    /// The claim the entry cites, when it is one. Stored as given: the
    /// claim page a reader follows decides who may see it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub claim_id: Option<Uuid>,
}

/// The dossier a client sends: the stored `properties.dossier` without
/// `item_id`, which the path supplies. An `item_id` in the body is accepted
/// only when it names the path's item.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DossierInput {
    #[serde(default)]
    pub item_id: Option<Uuid>,
    pub question: String,
    #[serde(default)]
    pub background: String,
    #[serde(default)]
    pub options: Vec<DossierOption>,
    #[serde(default)]
    pub recommendation: Option<DossierRecommendation>,
    #[serde(default)]
    pub cluster: Option<String>,
    /// What rides on the decision. A blank value is stored as absent.
    #[serde(default)]
    pub stakes: Option<String>,
    /// The evidence the dossier cites.
    #[serde(default)]
    pub context: Vec<DossierContext>,
}

/// `properties.dossier` exactly as stored (contract (b)). `recommendation`
/// and `cluster` serialize as an explicit `null` when absent, so the
/// canonical JSON (and so the content digest) is one string per dossier.
/// `stakes` and `context` are OMITTED when absent or empty, so a dossier
/// without them has the canonical JSON (and digest) it had before they
/// existed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Dossier {
    pub item_id: Uuid,
    pub question: String,
    pub background: String,
    pub options: Vec<DossierOption>,
    pub recommendation: Option<DossierRecommendation>,
    pub cluster: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stakes: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context: Vec<DossierContext>,
}

/// A dossier request (`PUT /api/v1/rulings/docket/:item_id/dossier`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutDossierRequest {
    /// The TEAM group that owns the dossier.
    pub group_id: Uuid,
    pub dossier: DossierInput,
}

/// The dossier write's answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PutDossierResponse {
    pub dossier_claim_id: Uuid,
    pub was_created: bool,
}

// =============================================================================
// PURE HELPERS (the shapes an importer must reproduce byte for byte)
// =============================================================================

/// A ruling claim's content (contract (c)).
#[must_use]
pub fn ruling_content(item_id: Uuid, choice: &str, note: &str) -> String {
    format!("Ruling on {item_id}: {choice}. {note}")
}

/// The first 16 hex characters of BLAKE3 over the canonical JSON of
/// `properties.dossier` (keys sorted recursively, compact).
///
/// # Errors
/// [`DocketError::Internal`] if the dossier does not serialize.
pub fn dossier_digest16(dossier: &Dossier) -> Result<String, DocketError> {
    let canonical = epigraph_crypto::to_canonical_json(dossier)
        .map_err(|e| DocketError::Internal(format!("could not canonicalize the dossier: {e}")))?;
    let digest = epigraph_crypto::ContentHasher::hash(canonical.as_bytes());
    Ok(digest
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect::<String>())
}

/// A dossier claim's content (contract (b)).
///
/// # Errors
/// As [`dossier_digest16`].
pub fn dossier_content(dossier: &Dossier) -> Result<String, DocketError> {
    Ok(format!(
        "Dossier for {} ({}): {}",
        dossier.item_id,
        dossier_digest16(dossier)?,
        dossier.question
    ))
}

/// `ruled_at` normalized to UTC with a fixed microsecond precision, so two
/// stored values order the same as strings and as timestamps. A time more
/// than [`MAX_RULED_AT_SKEW_SECS`] ahead of `now` is refused.
///
/// # Errors
/// [`DocketError::Invalid`] on field `ruled_at` for an unparseable or future
/// time.
pub fn normalize_ruled_at(raw: Option<&str>, now: DateTime<Utc>) -> Result<String, DocketError> {
    let at = match raw {
        None => now,
        Some(s) => DateTime::parse_from_rfc3339(s)
            .map_err(|e| {
                DocketError::invalid(
                    "ruled_at",
                    format!("ruled_at must be an RFC 3339 timestamp: {e}"),
                )
            })?
            .with_timezone(&Utc),
    };
    if at > now + chrono::Duration::seconds(MAX_RULED_AT_SKEW_SECS) {
        return Err(DocketError::invalid(
            "ruled_at",
            "ruled_at lies in the future; a ruling records when it was made",
        ));
    }
    Ok(at.to_rfc3339_opts(SecondsFormat::Micros, true))
}

/// `option_label` as stored: absent when blank.
#[must_use]
pub fn option_label_of(label: Option<&str>) -> Option<&str> {
    label.filter(|l| !l.trim().is_empty())
}

/// The bounds of a ruling's `choice`, `note` and `option_label`.
///
/// # Errors
/// [`DocketError::Invalid`] on field `choice`, `note` or `option_label`.
pub fn validate_ruling(req: &RecordRulingRequest) -> Result<(), DocketError> {
    let n = req.choice.chars().count();
    if req.choice.trim().is_empty() || n > MAX_CHOICE_CHARS {
        return Err(DocketError::invalid(
            "choice",
            format!("choice must be 1..={MAX_CHOICE_CHARS} characters and not blank"),
        ));
    }
    if req.note.len() > MAX_NOTE_BYTES {
        return Err(DocketError::invalid(
            "note",
            format!("note must be at most {MAX_NOTE_BYTES} bytes"),
        ));
    }
    if option_label_of(req.option_label.as_deref())
        .is_some_and(|l| l.chars().count() > MAX_OPTION_LABEL_CHARS)
    {
        return Err(DocketError::invalid(
            "option_label",
            format!("option_label must be at most {MAX_OPTION_LABEL_CHARS} characters"),
        ));
    }
    Ok(())
}

/// The bounds of a ruling's `legacy_claim_ids` on `item_id`: at most
/// [`MAX_LEGACY_CLAIM_IDS`], no id twice, and never the item itself.
///
/// # Errors
/// [`DocketError::Invalid`] on field `legacy_claim_ids`.
pub fn validate_legacy_claim_ids(item_id: Uuid, ids: &[Uuid]) -> Result<(), DocketError> {
    if ids.len() > MAX_LEGACY_CLAIM_IDS {
        return Err(DocketError::invalid(
            "legacy_claim_ids",
            format!("legacy_claim_ids names at most {MAX_LEGACY_CLAIM_IDS} claims"),
        ));
    }
    let mut seen = std::collections::HashSet::new();
    for id in ids {
        if *id == item_id {
            return Err(DocketError::invalid(
                "legacy_claim_ids",
                "legacy_claim_ids names the docket item itself; name the earlier ruling claims",
            ));
        }
        if !seen.insert(*id) {
            return Err(DocketError::invalid(
                "legacy_claim_ids",
                format!("legacy_claim_ids names claim {id} twice"),
            ));
        }
    }
    Ok(())
}

/// `stakes` as stored: absent when blank, else at most [`MAX_STAKES_CHARS`].
///
/// # Errors
/// [`DocketError::Invalid`] on `dossier.stakes` when it is too long.
pub fn stakes_of(stakes: Option<String>) -> Result<Option<String>, DocketError> {
    let Some(s) = stakes.filter(|s| !s.trim().is_empty()) else {
        return Ok(None);
    };
    if s.chars().count() > MAX_STAKES_CHARS {
        return Err(DocketError::invalid(
            "dossier.stakes",
            format!("dossier.stakes must be at most {MAX_STAKES_CHARS} characters"),
        ));
    }
    Ok(Some(s))
}

/// The bounds of a dossier's `context`: at most [`MAX_CONTEXT_ENTRIES`]
/// entries, each with a `kind` from [`CONTEXT_KINDS`], a non-blank `ref` and
/// `title` of at most [`MAX_CONTEXT_FIELD_CHARS`], a `why` of at most
/// [`MAX_CONTEXT_FIELD_CHARS`] and an `excerpt` of at most
/// [`MAX_CONTEXT_EXCERPT_CHARS`] (both may be blank). A `claim_id` is not
/// looked up.
///
/// # Errors
/// [`DocketError::Invalid`] naming the first field that fails.
pub fn validate_context(context: &[DossierContext]) -> Result<(), DocketError> {
    if context.len() > MAX_CONTEXT_ENTRIES {
        return Err(DocketError::invalid(
            "dossier.context",
            format!("dossier.context has at most {MAX_CONTEXT_ENTRIES} entries"),
        ));
    }
    for (i, c) in context.iter().enumerate() {
        if !CONTEXT_KINDS.contains(&c.kind.as_str()) {
            return Err(DocketError::invalid(
                &format!("dossier.context[{i}].kind"),
                format!("kind must be one of {}", CONTEXT_KINDS.join(", ")),
            ));
        }
        for (part, value, max, may_be_blank) in [
            ("ref", &c.reference, MAX_CONTEXT_FIELD_CHARS, false),
            ("title", &c.title, MAX_CONTEXT_FIELD_CHARS, false),
            ("excerpt", &c.excerpt, MAX_CONTEXT_EXCERPT_CHARS, true),
            ("why", &c.why, MAX_CONTEXT_FIELD_CHARS, true),
        ] {
            if !may_be_blank && value.trim().is_empty() {
                return Err(DocketError::invalid(
                    &format!("dossier.context[{i}].{part}"),
                    format!("every context entry needs a non-blank {part}"),
                ));
            }
            if value.chars().count() > max {
                return Err(DocketError::invalid(
                    &format!("dossier.context[{i}].{part}"),
                    format!("a context entry's {part} is at most {max} characters"),
                ));
            }
        }
    }
    Ok(())
}

/// The stored dossier of `item_id` from a client's input.
///
/// # Errors
/// [`DocketError::Invalid`] when the input names another item, has a blank
/// question, or breaks a bound of [`stakes_of`] or [`validate_context`].
pub fn dossier_from_input(item_id: Uuid, input: DossierInput) -> Result<Dossier, DocketError> {
    if input.item_id.is_some_and(|id| id != item_id) {
        return Err(DocketError::invalid(
            "dossier.item_id",
            "dossier.item_id names a different item than the path",
        ));
    }
    if input.question.trim().is_empty() {
        return Err(DocketError::invalid(
            "dossier.question",
            "dossier.question must not be blank",
        ));
    }
    let stakes = stakes_of(input.stakes)?;
    validate_context(&input.context)?;
    Ok(Dossier {
        item_id,
        question: input.question,
        background: input.background,
        options: input.options,
        recommendation: input.recommendation,
        cluster: input.cluster,
        stakes,
        context: input.context,
    })
}

/// Whether `labels` let a dossier be filed on a current claim: ANY of
/// [`DOCKET_LABELS`] (`decision`, `decision-needed`, `graph_conflict`) or
/// [`DOCKET_LABEL`], and not [`OPERATOR_RULING_LABEL`].
///
/// Deliberately broader than the docket itself: a `decision`-only claim is
/// not a docket item (it reads as a record of a decision already taken), but
/// it may take a dossier, and the dossier is what puts a real question
/// without `backlog` on the docket. A dossier never writes a label on the
/// item. A claim labelled `decision-record` still takes one, as it did before
/// the docket predicate existed, but the dossier never lists it: the docket
/// excludes [`DECISION_RECORD_LABEL`] before any term. Every docket item
/// passes this check (each carries one of these labels), so it needs no
/// database read.
///
/// [`DECISION_RECORD_LABEL`]: epigraph_db::repos::rulings_docket::DECISION_RECORD_LABEL
#[must_use]
pub fn is_dossier_eligible(labels: &[String]) -> bool {
    labels
        .iter()
        .any(|l| DOCKET_LABELS.contains(&l.as_str()) || l == DOCKET_LABEL)
        && !labels.iter().any(|l| l == OPERATOR_RULING_LABEL)
}

/// What a write gate admits the item for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocketWrite {
    /// A ruling: the item must be a docket item ([`require_docket_item`]).
    Ruling,
    /// A dossier: the item must take one ([`require_dossier_target`]).
    Dossier,
}

/// The claim's text for a refused item, naming the docket predicate.
const NOT_A_DOCKET_ITEM: &str =
    "a current, committed claim, not labelled operator-ruling or decision-record, \
     that carries docket, or both decision and backlog, or decision-needed or graph_conflict, or \
     has a dossier or a ruling you can read";

/// Read the claim through `viewer`: 404 when it cannot be read, else whether
/// it is current and committed (migration 417), and its labels.
async fn readable_item(
    conn: &mut PgConnection,
    viewer: &Viewer,
    item_id: Uuid,
) -> Result<(bool, Vec<String>), DocketError> {
    match ClaimRepository::get_by_id_with_labels(&mut *conn, viewer, ClaimId::from_uuid(item_id))
        .await?
    {
        Some((item, labels)) => {
            let live = item.is_current && is_committed(conn, viewer, item_id).await?;
            Ok((live, labels))
        }
        None => Err(DocketError::NotFound {
            entity: "claim".to_string(),
            id: item_id.to_string(),
        }),
    }
}

/// Whether no review holds `claim_id`, which `viewer` reads: it is neither
/// waiting nor rejected.
async fn is_committed(
    conn: &mut PgConnection,
    viewer: &Viewer,
    claim_id: Uuid,
) -> Result<bool, DocketError> {
    Ok(
        CandidateStateRepository::uncommitted_state(conn, viewer, claim_id)
            .await?
            .is_none(),
    )
}

/// Whether `item_id` is a docket item to `viewer`, by the docket read's own
/// predicate (`RulingsDocketRepository::item_by_id`), so the list, the item
/// read and the record gate cannot disagree.
async fn passes_docket_predicate(
    conn: &mut PgConnection,
    viewer: &Viewer,
    item_id: Uuid,
) -> Result<bool, DocketError> {
    Ok(
        RulingsDocketRepository::item_by_id(&mut *conn, viewer, item_id)
            .await?
            .is_some(),
    )
}

// =============================================================================
// THE GATE AND THE WRITE
// =============================================================================

/// Read the item through `viewer`: 404 when it cannot be read, 400 when it is
/// not a docket item (`epigraph_db::repos::rulings_docket::item_predicate`,
/// the predicate the docket read runs).
///
/// # Errors
/// [`DocketError::NotFound`], [`DocketError::Invalid`], or the read's
/// [`DocketError::Db`].
pub async fn require_docket_item(
    conn: &mut PgConnection,
    viewer: &Viewer,
    item_id: Uuid,
) -> Result<(), DocketError> {
    readable_item(&mut *conn, viewer, item_id).await?;
    if !passes_docket_predicate(&mut *conn, viewer, item_id).await? {
        return Err(DocketError::invalid(
            "item_id",
            format!("claim {item_id} is not a docket item ({NOT_A_DOCKET_ITEM})"),
        ));
    }
    Ok(())
}

/// Read the item through `viewer`: 404 when it cannot be read, 400 when it
/// takes no dossier. A current, committed claim takes one when its labels are
/// [`is_dossier_eligible`].
///
/// # Errors
/// [`DocketError::NotFound`], [`DocketError::Invalid`], or the read's
/// [`DocketError::Db`].
pub async fn require_dossier_target(
    conn: &mut PgConnection,
    viewer: &Viewer,
    item_id: Uuid,
) -> Result<(), DocketError> {
    let (live, labels) = readable_item(&mut *conn, viewer, item_id).await?;
    if live && is_dossier_eligible(&labels) {
        return Ok(());
    }
    Err(DocketError::invalid(
        "item_id",
        format!(
            "claim {item_id} takes no dossier: it must be a current, committed claim labelled \
             one of {}, {DOCKET_LABEL}, and not {OPERATOR_RULING_LABEL}",
            DOCKET_LABELS.join(", ")
        ),
    ))
}

/// The read-only gate, on `read` (stamped with `viewer`): for a ruling, that
/// the caller is a registered human operator ([`require_human_operator`]);
/// then the item, for `write` ([`require_docket_item`] for a ruling,
/// [`require_dossier_target`] for a dossier); then the team. Returns the D-V3
/// grant when the caller writes the team through its live human.
///
/// A front end refuses a token that is not the person's own before it calls
/// this ([`not_the_operator`]): the database reads the principal only.
///
/// The item is read through the viewer first (404). The named group's row is
/// read on the same stamped connection, where row security shows only a
/// group the caller may see, so only a visible personal group is recognised;
/// another agent's personal group is answered 403 like any group the caller
/// does not write. `ClaimRepository::resolve_visibility_choice` is the
/// caller's OWN write authority (definers bound to the caller as principal,
/// migration 346).
///
/// # Errors
/// As [`require_human_operator`] (a ruling only), then
/// [`require_docket_item`] or [`require_dossier_target`];
/// [`DocketError::Invalid`] on `group_id` for a visible personal group;
/// [`DocketError::Forbidden`] when the caller does not write the team.
pub async fn gate(
    read: &mut PgConnection,
    viewer: &Viewer,
    caller: Uuid,
    item_id: Uuid,
    group_id: Uuid,
    write: DocketWrite,
) -> Result<Option<epigraph_db::TeamWriteGrant>, DocketError> {
    match write {
        DocketWrite::Ruling => {
            require_human_operator(&mut *read, caller, RULING_ACT).await?;
            require_docket_item(&mut *read, viewer, item_id).await?;
        }
        DocketWrite::Dossier => require_dossier_target(&mut *read, viewer, item_id).await?,
    }
    team_gate(read, caller, group_id).await
}

/// The team half of [`gate`], on `read` (stamped with the caller's viewer):
/// `group_id` is not a visible personal group, and the caller writes it,
/// directly or through its live human (then the D-V3 grant is returned).
///
/// # Errors
/// As [`gate`], without the item checks.
pub async fn team_gate(
    read: &mut PgConnection,
    caller: Uuid,
    group_id: Uuid,
) -> Result<Option<epigraph_db::TeamWriteGrant>, DocketError> {
    if GroupRepository::get_by_id_conn(&mut *read, group_id)
        .await?
        .is_some_and(|g| g.did_key.starts_with(PERSONAL_DID_PREFIX))
    {
        return Err(DocketError::invalid(
            "group_id",
            "group_id names a personal group; a ruling or dossier is owned by the TEAM group, \
             never a personal one",
        ));
    }

    match ClaimRepository::resolve_visibility_choice(
        &mut *read,
        caller,
        epigraph_core::VisibilityChoice::Team(Some(group_id)),
    )
    .await
    {
        Ok(resolution) => Ok(resolution.grant().cloned()),
        Err(DbError::Refused {
            kind: epigraph_db::RefusalKind::Authority,
            ..
        }) => Err(DocketError::Forbidden(format!(
            "you are not a writer of team group {group_id} (a live writer or admin membership, \
             yours or your human's); nothing was written"
        ))),
        Err(e) => Err(e.into()),
    }
}

/// Whether a repository error is a `42501` (insufficient privilege).
fn is_insufficient_privilege(err: &DbError) -> bool {
    matches!(err, DbError::QueryFailed { source }
        if source
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .as_deref()
            == Some("42501"))
}

/// A 42501 from a write on the stamped transaction is a denial, not a fault.
fn write_error(what: &'static str) -> impl Fn(DbError) -> DocketError {
    move |e| {
        if is_insufficient_privilege(&e) {
            DocketError::WriteRefused(what)
        } else {
            DocketError::Db(e)
        }
    }
}

/// What one record write produced.
struct Written {
    claim: Claim,
    was_created: bool,
}

/// Write (or find) the caller's record claim about `item_id` on `tx`, with
/// its label and properties when it is new, then the `item -<relationship>->
/// claim` edge and, for a new claim, the caller's `AUTHORED` edge. A found
/// claim must already carry `label` and name `item_id` under
/// `properties.<property_key>.item_id`, else 409.
///
/// The calls that take no viewer: the caller's own agent row (its key, when
/// nothing attests); the label, the properties and both edges, written on the
/// transaction stamped from the caller after the item was read through the
/// viewer (the edges' tenancy trigger and WITH CHECK decide the edges); and
/// [`owner_of`], the tenancy of the duplicate `create_or_get_signed` just
/// found through the viewer, on the same transaction.
#[allow(clippy::too_many_arguments)]
async fn write_record(
    tx: &mut PgConnection,
    attest: Option<EdgeSigningKey<'_>>,
    viewer: &Viewer,
    caller: Uuid,
    team: Uuid,
    item_id: Uuid,
    content: String,
    label: &str,
    property_key: &str,
    property: serde_json::Value,
    relationship: &str,
) -> Result<Written, DocketError> {
    // The row's key: the front end's signer when it attests (as `POST
    // /api/v1/claims` does, backlog 953d5707), else the author's own.
    let row_key = match attest {
        Some(k) => k.signer.public_key(),
        None => {
            epigraph_db::AgentRepository::get_by_id(&mut *tx, AgentId::from_uuid(caller))
                .await?
                .ok_or_else(|| {
                    DocketError::Unauthorized(format!(
                        "token names agent {caller}, which does not exist"
                    ))
                })?
                .public_key
        }
    };
    let truth = TruthValue::new(RECORD_TRUTH)
        .map_err(|e| DocketError::Internal(format!("record truth value: {e}")))?;
    let mut claim = Claim::new(content, AgentId::from_uuid(caller), row_key, truth);
    let digest = epigraph_crypto::ContentHasher::hash(claim.content.as_bytes());
    let signer_id = attest.map(|k| {
        claim.content_hash = digest;
        claim.signature = Some(
            k.signer
                .sign_entity(epigraph_crypto::SignedEntity::Claim, &digest),
        );
        k.signer_id
    });

    let (row, was_created) = ClaimRepository::create_or_get_signed(
        &mut *tx,
        viewer,
        &claim,
        epigraph_core::TenancyDecl::group(team),
        signer_id,
    )
    .await
    .map_err(write_error("team group"))?;
    let claim_id = row.id.as_uuid();

    if was_created {
        ClaimRepository::update_labels_conn(&mut *tx, claim_id, &[label.to_string()], &[])
            .await
            .map_err(write_error("claim"))?;
        ClaimRepository::set_properties_conn(
            &mut *tx,
            row.id,
            serde_json::json!({ property_key: property }),
        )
        .await
        .map_err(write_error("claim"))?;
    } else {
        // A dedup hit is adopted only when it is still live and owned by the
        // team the caller asked for; else answering it would tell the caller
        // a record exists that the read side does not show (a retired claim)
        // or that another team owns. 409, not a second claim: (content_hash,
        // agent) has no unique index (migration 150) and the lookup is
        // unordered, so a second match would make every later re-submit pick
        // one at random.
        if !row.is_current {
            return Err(DocketError::Conflict(format!(
                "you already authored claim {claim_id} with this content, and it has been \
                 retired; change the text to record it again; nothing was written"
            )));
        }
        if owner_of(&mut *tx, claim_id).await? != team {
            return Err(DocketError::Conflict(format!(
                "you already authored claim {claim_id} with this content, and it is not owned \
                 by group {team}; nothing was written"
            )));
        }
        // A dedup hit is adopted only when it IS this item's record.
        let labels = ClaimRepository::get_by_id_with_labels(&mut *tx, viewer, row.id)
            .await?
            .map(|(_, labels)| labels)
            .unwrap_or_default();
        let props = ClaimRepository::get_properties(&mut *tx, viewer, row.id)
            .await?
            .unwrap_or(serde_json::Value::Null);
        let names_item = props
            .get(property_key)
            .and_then(|p| p.get("item_id"))
            .and_then(serde_json::Value::as_str)
            == Some(item_id.to_string().as_str());
        if !labels.iter().any(|l| l == label) || !names_item {
            return Err(DocketError::Conflict(format!(
                "you already authored claim {claim_id} with this content, and it is not a \
                 `{label}` record of item {item_id}; nothing was written"
            )));
        }
    }

    EdgeRepository::create_if_not_exists_signed_conn(
        &mut *tx,
        attest,
        item_id,
        "claim",
        claim_id,
        "claim",
        relationship,
        None,
        None,
        None,
    )
    .await
    .map_err(write_error("edge"))?;
    if was_created {
        EdgeRepository::create_if_not_exists_signed_conn(
            &mut *tx, attest, caller, "agent", claim_id, "claim", "AUTHORED", None, None, None,
        )
        .await
        .map_err(write_error("edge"))?;
    }

    Ok(Written {
        claim: row,
        was_created,
    })
}

/// The owner group of `claim_id`, read on the write transaction.
async fn owner_of(conn: &mut PgConnection, claim_id: Uuid) -> Result<Uuid, DocketError> {
    ClaimRepository::tenancy_on_session_conn(conn, &[claim_id])
        .await?
        .into_iter()
        .next()
        .map(|(_, _, owner)| owner)
        .ok_or_else(|| {
            DocketError::Internal(format!(
                "claim {claim_id} was written but its tenancy is not readable"
            ))
        })
}

/// The ordering key of a ruling: `ruled_at` when it parses, else the claim's
/// `created_at`; ties by id.
fn ruling_order_key(ruled_at: &str, created_at: DateTime<Utc>, id: Uuid) -> (DateTime<Utc>, Uuid) {
    let at = DateTime::parse_from_rfc3339(ruled_at)
        .map(|t| t.with_timezone(&Utc))
        .unwrap_or(created_at);
    (at, id)
}

/// Whether two RFC 3339 times name the same instant (false if either does
/// not parse).
fn same_instant(a: &str, b: &str) -> bool {
    match (
        DateTime::parse_from_rfc3339(a),
        DateTime::parse_from_rfc3339(b),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// A stored ruling claim as a [`Ruling`] (with `is_current` false), or
/// `None` when the claim is not a current, committed `operator-ruling` of
/// `item_id`.
async fn read_ruling(
    conn: &mut PgConnection,
    viewer: &Viewer,
    claim_id: Uuid,
    item_id: Uuid,
) -> Result<Option<Ruling>, DocketError> {
    let Some((claim, labels)) =
        ClaimRepository::get_by_id_with_labels(&mut *conn, viewer, ClaimId::from_uuid(claim_id))
            .await?
    else {
        return Ok(None);
    };
    if !claim.is_current
        || !labels.iter().any(|l| l == OPERATOR_RULING_LABEL)
        || !is_committed(&mut *conn, viewer, claim_id).await?
    {
        return Ok(None);
    }
    let props = ClaimRepository::get_properties(&mut *conn, viewer, claim.id)
        .await?
        .unwrap_or(serde_json::Value::Null);
    let r = &props["ruling"];
    if r["item_id"].as_str() != Some(item_id.to_string().as_str()) {
        return Ok(None);
    }
    let text = |k: &str| r[k].as_str().unwrap_or_default().to_string();
    Ok(Some(Ruling {
        claim_id,
        item_id,
        choice: text("choice"),
        note: text("note"),
        ruled_at: text("ruled_at"),
        option_label: r["option_label"].as_str().map(str::to_string),
        author_agent_id: claim.agent_id.as_uuid(),
        owner_group_id: owner_of(conn, claim_id).await?,
        created_at: claim.created_at,
        is_current: false,
    }))
}

/// `ruling` with `is_current` decided against every current ruling of the
/// item the caller can read through `item -RESOLVED_BY->` edges.
async fn with_currency(
    conn: &mut PgConnection,
    viewer: &Viewer,
    mut ruling: Ruling,
) -> Result<Ruling, DocketError> {
    let mine = ruling_order_key(&ruling.ruled_at, ruling.created_at, ruling.claim_id);
    let edges = EdgeRepository::get_by_source(&mut *conn, viewer, ruling.item_id, "claim").await?;
    let mut newest = true;
    for e in edges {
        if e.relationship != RESOLVED_BY
            || e.target_type != "claim"
            || e.valid_to.is_some()
            || e.target_id == ruling.claim_id
        {
            continue;
        }
        if let Some(other) = read_ruling(conn, viewer, e.target_id, ruling.item_id).await? {
            if ruling_order_key(&other.ruled_at, other.created_at, other.claim_id) > mine {
                newest = false;
                break;
            }
        }
    }
    ruling.is_current = newest;
    Ok(ruling)
}

/// Every `legacy_claim_ids` entry is a claim `viewer` reads on `conn`.
///
/// # Errors
/// [`DocketError::Invalid`] on `legacy_claim_ids` for an id the caller
/// cannot read (answered as missing, whether or not it exists).
async fn require_readable_legacy(
    conn: &mut PgConnection,
    viewer: &Viewer,
    ids: &[Uuid],
) -> Result<(), DocketError> {
    for id in ids {
        if ClaimRepository::get_by_id(&mut *conn, viewer, ClaimId::from_uuid(*id))
            .await?
            .is_none()
        {
            return Err(DocketError::invalid(
                "legacy_claim_ids",
                format!("legacy claim {id} not found"),
            ));
        }
    }
    Ok(())
}

/// `legacy -derived_from-> ruling` for each of `legacy`, on `tx` (stamped
/// from the caller), signed with `attest` at INSERT; an edge that exists is
/// kept. The edges tenancy trigger decides each edge's owner from its
/// endpoints: the ruling's team for a public legacy claim or one the team
/// owns; for a legacy claim private to ANOTHER group, that group (the source
/// end), co-owned by the team, which the caller must be able to write, else
/// the insert is refused and the caller's transaction rolls back.
async fn link_legacy(
    tx: &mut PgConnection,
    attest: Option<EdgeSigningKey<'_>>,
    ruling: Uuid,
    legacy: &[Uuid],
) -> Result<(), DocketError> {
    for id in legacy {
        if *id == ruling {
            return Err(DocketError::invalid(
                "legacy_claim_ids",
                "legacy_claim_ids names this ruling itself",
            ));
        }
        EdgeRepository::create_if_not_exists_signed_conn(
            &mut *tx,
            attest,
            *id,
            "claim",
            ruling,
            "claim",
            DERIVED_FROM,
            None,
            None,
            None,
        )
        .await
        .map_err(write_error("edge"))?;
    }
    Ok(())
}

/// Record `request`'s ruling on `item_id` on `tx`, a transaction stamped from
/// `caller` (with the grant [`gate`] answered) whose viewer is `viewer`.
/// `ruled_at` is the [`normalize_ruled_at`] value. The ruling is linked to
/// each of `request.legacy_claim_ids` (`legacy -derived_from-> ruling`), a
/// new ruling and a re-submitted one alike. The caller commits; on an error
/// nothing must be committed.
///
/// # Errors
/// As [`require_human_operator`] and [`require_docket_item`] (both re-decided
/// on `tx`); [`DocketError::Invalid`] on `legacy_claim_ids` for one out of
/// bounds ([`validate_legacy_claim_ids`]) or one the caller cannot read; [`DocketError::Conflict`] for a matched
/// record that is not this item's current ruling;
/// [`DocketError::WriteRefused`] for a write the database refused.
pub async fn record_ruling_on(
    tx: &mut PgConnection,
    attest: Option<EdgeSigningKey<'_>>,
    viewer: &Viewer,
    caller: Uuid,
    item_id: Uuid,
    request: &RecordRulingRequest,
    ruled_at: &str,
) -> Result<RecordRulingResponse, DocketError> {
    // Re-decided on the write transaction: the gate's read scope is gone.
    require_human_operator(&mut *tx, caller, RULING_ACT).await?;
    require_docket_item(&mut *tx, viewer, item_id).await?;
    validate_legacy_claim_ids(item_id, &request.legacy_claim_ids)?;
    require_readable_legacy(&mut *tx, viewer, &request.legacy_claim_ids).await?;
    let mut property = serde_json::json!({
        "item_id": item_id,
        "choice": request.choice,
        "note": request.note,
        "ruled_at": ruled_at,
    });
    if let Some(label) = option_label_of(request.option_label.as_deref()) {
        property["option_label"] = serde_json::Value::from(label);
    }
    let written = write_record(
        &mut *tx,
        attest,
        viewer,
        caller,
        request.group_id,
        item_id,
        ruling_content(item_id, &request.choice, &request.note),
        OPERATOR_RULING_LABEL,
        "ruling",
        property,
        RESOLVED_BY,
    )
    .await?;
    let claim_id = written.claim.id.as_uuid();
    let ruling = read_ruling(&mut *tx, viewer, claim_id, item_id)
        .await?
        .ok_or_else(|| {
            DocketError::Internal(format!(
                "ruling {claim_id} was written but does not read back"
            ))
        })?;
    let ruling = with_currency(&mut *tx, viewer, ruling).await?;
    // A repeat of an OLDER ruling (moot, then reopen, then moot again) matches
    // the first one on (content_hash, author), which is not current: a 200
    // would report the item ruled while it stays on the later choice. Refused
    // unless it is the same ruling re-sent with its own `ruled_at` (an import
    // re-run), which is idempotent. The caller drops `tx`: nothing commits.
    if !written.was_created && !ruling.is_current && !same_instant(&ruling.ruled_at, ruled_at) {
        return Err(DocketError::Conflict(format!(
            "you already recorded this ruling as claim {claim_id}, and a later ruling \
             supersedes it; add to the note to record it again; nothing was written"
        )));
    }
    // On a re-submit too: a ruling recorded before its legacy claims were
    // known gains the links by being sent again with them.
    link_legacy(&mut *tx, attest, claim_id, &request.legacy_claim_ids).await?;
    Ok(RecordRulingResponse {
        ruling,
        was_created: written.was_created,
    })
}

/// Record `dossier` for its item on `tx`, a transaction stamped from `caller`
/// (with the grant [`gate`] answered) whose viewer is `viewer`, owned by
/// `group_id`. The caller commits.
///
/// # Errors
/// As [`require_dossier_target`] (re-decided on `tx`); [`DocketError::Conflict`]
/// for a matched record that is not this item's dossier;
/// [`DocketError::WriteRefused`] for a write the database refused.
pub async fn put_dossier_on(
    tx: &mut PgConnection,
    attest: Option<EdgeSigningKey<'_>>,
    viewer: &Viewer,
    caller: Uuid,
    group_id: Uuid,
    dossier: &Dossier,
) -> Result<PutDossierResponse, DocketError> {
    let item_id = dossier.item_id;
    let content = dossier_content(dossier)?;
    require_dossier_target(&mut *tx, viewer, item_id).await?;
    let property = serde_json::to_value(dossier)
        .map_err(|e| DocketError::Internal(format!("could not serialize the dossier: {e}")))?;
    let written = write_record(
        &mut *tx,
        attest,
        viewer,
        caller,
        group_id,
        item_id,
        content,
        RULING_DOSSIER_LABEL,
        "dossier",
        property,
        RELATES_TO,
    )
    .await?;
    Ok(PutDossierResponse {
        dossier_claim_id: written.claim.id.as_uuid(),
        was_created: written.was_created,
    })
}

// =============================================================================
// DECISION ITEMS AND COMPLETE DOSSIERS (the MCP docket tools)
// =============================================================================

/// A decision dossier as an agent files it (the MCP docket tools): every
/// part an operator needs to rule, checked by [`decision_dossier`]. It is
/// stored as the docket's [`Dossier`]: `stakes` and `context` as the
/// dossier's own fields, and `evidence` folded into `background`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DecisionDossier {
    /// The question the operator rules on.
    pub question: String,
    /// What led to the decision.
    pub background: String,
    /// What rides on it: what goes wrong if it is decided badly or late.
    pub stakes: String,
    /// At least two options, each with a unique key and a non-blank label,
    /// consequence, effort and follow_up.
    pub options: Vec<DossierOption>,
    /// The recommended option (its key must name one of `options`) and why.
    pub recommendation: DossierRecommendation,
    /// Ids (uuids) of claims you can read that support the dossier (1 to
    /// 50).
    pub evidence: Vec<String>,
    /// Optional conflict-cluster key, for a `graph_conflict` item.
    #[serde(default)]
    pub cluster: Option<String>,
    /// Optional evidence entries (at most 20): kind (graph, code, doc, pr or
    /// arch_review), ref, title, excerpt, why and an optional claim_id.
    #[serde(default)]
    pub context: Vec<DossierContext>,
}

/// The stored dossier of `item_id` from a [`DecisionDossier`], after every
/// check: non-blank question, background and stakes (stakes within
/// [`stakes_of`]); at least two options with unique keys and every field
/// non-blank; a recommendation naming one of them with a non-blank
/// rationale; one to [`MAX_EVIDENCE_IDS`] distinct evidence ids; a context
/// within [`validate_context`]. `background` becomes
/// `<background>\n\nEvidence: <id>, <id>...`.
/// Returns the dossier and its distinct evidence ids, which the front end
/// checks with [`require_readable_evidence`].
///
/// # Errors
/// [`DocketError::Invalid`] naming the first field that fails.
pub fn decision_dossier(
    item_id: Uuid,
    input: DecisionDossier,
) -> Result<(Dossier, Vec<Uuid>), DocketError> {
    let blank = |s: &str| s.trim().is_empty();
    for (field, value) in [
        ("dossier.question", &input.question),
        ("dossier.background", &input.background),
        ("dossier.stakes", &input.stakes),
        (
            "dossier.recommendation.rationale",
            &input.recommendation.rationale,
        ),
    ] {
        if blank(value) {
            return Err(DocketError::invalid(
                field,
                format!("{field} must not be blank"),
            ));
        }
    }
    if input.options.len() < 2 {
        return Err(DocketError::invalid(
            "dossier.options",
            "a decision needs at least two options",
        ));
    }
    let mut keys = std::collections::HashSet::new();
    for (i, o) in input.options.iter().enumerate() {
        for (part, value) in [
            ("key", &o.key),
            ("label", &o.label),
            ("consequence", &o.consequence),
            ("effort", &o.effort),
            ("follow_up", &o.follow_up),
        ] {
            if blank(value) {
                return Err(DocketError::invalid(
                    &format!("dossier.options[{i}].{part}"),
                    format!("every option needs a non-blank {part}"),
                ));
            }
        }
        if !keys.insert(o.key.trim()) {
            return Err(DocketError::invalid(
                &format!("dossier.options[{i}].key"),
                format!("option key {:?} is used twice", o.key),
            ));
        }
    }
    if !keys.contains(input.recommendation.option_key.trim()) {
        return Err(DocketError::invalid(
            "dossier.recommendation.option_key",
            "the recommendation must name the key of one of the options",
        ));
    }
    // Distinct ids in first-seen order. A set answers membership, and the
    // cap is checked as each new id arrives, so a body of any length costs
    // one pass and at most `MAX_EVIDENCE_IDS + 1` distinct ids are held.
    let mut evidence: Vec<Uuid> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (i, raw) in input.evidence.iter().enumerate() {
        let id = Uuid::parse_str(raw.trim()).map_err(|_| {
            DocketError::invalid(
                &format!("dossier.evidence[{i}]"),
                format!("{raw:?} is not a claim id"),
            )
        })?;
        if seen.insert(id) {
            if evidence.len() == MAX_EVIDENCE_IDS {
                return Err(DocketError::invalid(
                    "dossier.evidence",
                    format!("at most {MAX_EVIDENCE_IDS} evidence ids"),
                ));
            }
            evidence.push(id);
        }
    }
    if evidence.is_empty() {
        return Err(DocketError::invalid(
            "dossier.evidence",
            "a dossier cites at least one evidence claim id",
        ));
    }
    let stakes = stakes_of(Some(input.stakes))?;
    validate_context(&input.context)?;
    let ids: Vec<String> = evidence.iter().map(Uuid::to_string).collect();
    let background = format!(
        "{}\n\nEvidence: {}",
        input.background.trim_end(),
        ids.join(", ")
    );
    let dossier = Dossier {
        item_id,
        question: input.question,
        background,
        options: input.options,
        recommendation: Some(input.recommendation),
        cluster: input.cluster,
        stakes,
        context: input.context,
    };
    Ok((dossier, evidence))
}

/// The evidence ids named in a [`decision_dossier`]'s background, each a
/// claim `viewer` reads on `conn`.
///
/// # Errors
/// [`DocketError::Invalid`] on `dossier.evidence` for an id the caller cannot
/// read (answered as missing, whether or not it exists).
pub async fn require_readable_evidence(
    conn: &mut PgConnection,
    viewer: &Viewer,
    evidence: &[Uuid],
) -> Result<(), DocketError> {
    for id in evidence {
        if ClaimRepository::get_by_id(&mut *conn, viewer, ClaimId::from_uuid(*id))
            .await?
            .is_none()
        {
            return Err(DocketError::invalid(
                "dossier.evidence",
                format!("evidence claim {id} not found"),
            ));
        }
    }
    Ok(())
}

/// The act a refused ruling names, whichever front end it came through.
pub const RULING_ACT: &str = "a docket ruling";

/// Refuse unless `caller` is a registered human operator
/// (`public.epigraph_is_human_operator`, migration 122: a live registry row
/// and its human OAuth client active), read on `conn`. An operated agent, a
/// delegated run token's principal, a service agent and a stdio server's own
/// agent are not: the rule migration 263 applies to a Person's own acts. The
/// predicate reads the PRINCIPAL only, so a front end also checks the token
/// is the human client's own and undelegated (refusing with
/// [`not_the_operator`]); an agent client's token naming the human's
/// principal passes this check alone.
///
/// # Errors
/// [`DocketError::Forbidden`] for any other caller; the read's
/// [`DocketError::Db`].
pub async fn require_human_operator(
    conn: &mut PgConnection,
    caller: Uuid,
    act: &str,
) -> Result<(), DocketError> {
    let human: bool = sqlx::query_scalar("SELECT public.epigraph_is_human_operator($1)")
        .bind(caller)
        .fetch_one(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
    if human {
        Ok(())
    } else {
        Err(not_the_operator(act))
    }
}

/// The refusal of `act` to a caller who is not the operator in person: the
/// answer of [`require_human_operator`], and of a front end whose token check
/// (a human client's own, undelegated token) refuses before the database is
/// asked.
#[must_use]
pub fn not_the_operator(act: &str) -> DocketError {
    DocketError::Forbidden(format!(
        "{act} records the operator's own decision: only a registered human operator signed in \
         as themselves may do it, never an agent acting for one; agents file items and \
         dossiers; nothing was written"
    ))
}

/// File a decision item (`content`, labelled [`DECISION_ITEM_LABELS`]) owned
/// by the TEAM `group_id` and authored by `caller`, on `tx` (stamped from the
/// caller with the grant [`team_gate`] answered, viewer `viewer`), with the
/// caller's `AUTHORED` edge. Returns `(item_id, was_created)`. An identical
/// re-submit by the same caller answers the existing item when it is still a
/// current docket item owned by `group_id`, else 409. The caller commits.
///
/// # Errors
/// [`DocketError::Invalid`] for blank or over-long content;
/// [`DocketError::Conflict`] for a matched claim that is not such an item;
/// [`DocketError::WriteRefused`] for a write the database refused.
pub async fn file_item_on(
    tx: &mut PgConnection,
    attest: Option<EdgeSigningKey<'_>>,
    viewer: &Viewer,
    caller: Uuid,
    group_id: Uuid,
    content: &str,
) -> Result<(Uuid, bool), DocketError> {
    if content.trim().is_empty() || content.len() > MAX_ITEM_BYTES {
        return Err(DocketError::invalid(
            "item",
            format!("the item text must be 1..={MAX_ITEM_BYTES} bytes and not blank"),
        ));
    }
    write_item(tx, attest, viewer, caller, group_id, content).await
}

/// The claim and edge writes of [`file_item_on`].
async fn write_item(
    tx: &mut PgConnection,
    attest: Option<EdgeSigningKey<'_>>,
    viewer: &Viewer,
    caller: Uuid,
    team: Uuid,
    content: &str,
) -> Result<(Uuid, bool), DocketError> {
    let row_key = match attest {
        Some(k) => k.signer.public_key(),
        None => {
            epigraph_db::AgentRepository::get_by_id(&mut *tx, AgentId::from_uuid(caller))
                .await?
                .ok_or_else(|| {
                    DocketError::Unauthorized(format!(
                        "token names agent {caller}, which does not exist"
                    ))
                })?
                .public_key
        }
    };
    let truth = TruthValue::new(RECORD_TRUTH)
        .map_err(|e| DocketError::Internal(format!("record truth value: {e}")))?;
    let mut claim = Claim::new(
        content.to_string(),
        AgentId::from_uuid(caller),
        row_key,
        truth,
    );
    let digest = epigraph_crypto::ContentHasher::hash(claim.content.as_bytes());
    let signer_id = attest.map(|k| {
        claim.content_hash = digest;
        claim.signature = Some(
            k.signer
                .sign_entity(epigraph_crypto::SignedEntity::Claim, &digest),
        );
        k.signer_id
    });
    let (row, was_created) = ClaimRepository::create_or_get_signed(
        &mut *tx,
        viewer,
        &claim,
        epigraph_core::TenancyDecl::group(team),
        signer_id,
    )
    .await
    .map_err(write_error("team group"))?;
    let item_id = row.id.as_uuid();
    if was_created {
        let labels: Vec<String> = DECISION_ITEM_LABELS
            .iter()
            .map(|l| (*l).to_string())
            .collect();
        ClaimRepository::update_labels_conn(&mut *tx, item_id, &labels, &[])
            .await
            .map_err(write_error("claim"))?;
        EdgeRepository::create_if_not_exists_signed_conn(
            &mut *tx, attest, caller, "agent", item_id, "claim", "AUTHORED", None, None, None,
        )
        .await
        .map_err(write_error("edge"))?;
    } else {
        // The same adoption rule as a record's: live, owned by the team asked
        // for, and still a docket item (the docket read's own predicate); else
        // 409 with nothing written.
        if !row.is_current
            || !passes_docket_predicate(&mut *tx, viewer, item_id).await?
            || owner_of(&mut *tx, item_id).await? != team
        {
            return Err(DocketError::Conflict(format!(
                "you already authored claim {item_id} with this text, and it is not a current \
                 docket item owned by group {team}; change the text to file it; nothing was \
                 written"
            )));
        }
    }
    Ok((item_id, was_created))
}

#[cfg(test)]
mod tests {
    use super::*;
    use epigraph_db::repos::rulings_docket::DECISION_RECORD_LABEL;

    fn sample() -> Dossier {
        Dossier {
            item_id: Uuid::parse_str("00000000-0000-0000-0000-0000000000a1").unwrap(),
            question: "Pick one?".to_string(),
            background: "Synthetic background.".to_string(),
            options: vec![DossierOption {
                key: "a".to_string(),
                label: "Option A".to_string(),
                consequence: "c".to_string(),
                effort: "s".to_string(),
                follow_up: "f".to_string(),
            }],
            recommendation: None,
            cluster: None,
            stakes: None,
            context: Vec::new(),
        }
    }

    /// `sample()`'s canonical JSON as stored before `stakes` and `context`
    /// existed. A hard-coded string, not a serialization of `sample()`, so a
    /// test that compares against it fails if the new fields ever start to
    /// serialize when absent (which would change every existing digest).
    const PRE_STAKES_CANONICAL: &str =
        "{\"background\":\"Synthetic background.\",\"cluster\":null,\
         \"item_id\":\"00000000-0000-0000-0000-0000000000a1\",\"options\":[{\
         \"consequence\":\"c\",\"effort\":\"s\",\"follow_up\":\"f\",\"key\":\"a\",\
         \"label\":\"Option A\"}],\"question\":\"Pick one?\",\"recommendation\":null}";

    /// The digest of `PRE_STAKES_CANONICAL`, computed from the string itself.
    fn pre_stakes_digest16() -> String {
        let full: String = epigraph_crypto::ContentHasher::hash(PRE_STAKES_CANONICAL.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        full[..16].to_string()
    }

    /// The canonical form an importer must reproduce: keys sorted
    /// recursively, compact, absent `recommendation` / `cluster` as `null`.
    #[test]
    fn the_dossier_canonical_json_is_fixed() {
        let canonical = epigraph_crypto::to_canonical_json(&sample()).unwrap();
        assert_eq!(canonical, PRE_STAKES_CANONICAL);
        let full: String = epigraph_crypto::ContentHasher::hash(canonical.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let expected = &full[..16];
        assert_eq!(dossier_digest16(&sample()).unwrap(), expected);
        assert_eq!(
            dossier_content(&sample()).unwrap(),
            format!("Dossier for 00000000-0000-0000-0000-0000000000a1 ({expected}): Pick one?")
        );
    }

    #[test]
    fn a_changed_dossier_has_a_different_digest() {
        let mut changed = sample();
        changed.cluster = Some("k".to_string());
        assert_ne!(
            dossier_digest16(&sample()).unwrap(),
            dossier_digest16(&changed).unwrap()
        );
    }

    fn input(v: serde_json::Value) -> DossierInput {
        serde_json::from_value(v).expect("a well-formed dossier input")
    }

    fn sample_input() -> serde_json::Value {
        serde_json::json!({
            "question": "Pick one?",
            "background": "Synthetic background.",
            "options": [{"key": "a", "label": "Option A", "consequence": "c",
                         "effort": "s", "follow_up": "f"}],
        })
    }

    /// A dossier filed without stakes and context, or with a blank stakes
    /// and an empty context, stores the canonical JSON (and so the digest) a
    /// dossier had before the two fields existed.
    #[test]
    fn a_dossier_without_stakes_or_context_keeps_its_digest() {
        let item = sample().item_id;
        let pinned_digest = pre_stakes_digest16();
        for extra in [
            serde_json::json!({}),
            serde_json::json!({"stakes": null, "context": []}),
            serde_json::json!({"stakes": "  \n"}),
        ] {
            let mut v = sample_input();
            v.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            let d = dossier_from_input(item, input(v)).unwrap();
            assert_eq!(
                epigraph_crypto::to_canonical_json(&d).unwrap(),
                PRE_STAKES_CANONICAL
            );
            assert_eq!(dossier_digest16(&d).unwrap(), pinned_digest);
        }
    }

    /// The stored shape of stakes and context: `ref` under its wire name, a
    /// missing `claim_id` omitted, a missing excerpt / why stored blank.
    #[test]
    fn stakes_and_context_have_a_fixed_canonical_json() {
        let mut v = sample_input();
        let o = v.as_object_mut().unwrap();
        o.insert("stakes".into(), "A late answer blocks the build.".into());
        o.insert(
            "context".into(),
            serde_json::json!([
                {"kind": "graph", "ref": "claim 0000000b", "title": "T1",
                 "excerpt": "E1", "why": "W1",
                 "claim_id": "00000000-0000-0000-0000-00000000000b"},
                {"kind": "code", "ref": "src/lib.rs", "title": "T2"},
            ]),
        );
        let d = dossier_from_input(sample().item_id, input(v)).unwrap();
        assert_eq!(
            epigraph_crypto::to_canonical_json(&d).unwrap(),
            "{\"background\":\"Synthetic background.\",\"cluster\":null,\
             \"context\":[{\"claim_id\":\"00000000-0000-0000-0000-00000000000b\",\
             \"excerpt\":\"E1\",\"kind\":\"graph\",\"ref\":\"claim 0000000b\",\
             \"title\":\"T1\",\"why\":\"W1\"},{\"excerpt\":\"\",\"kind\":\"code\",\
             \"ref\":\"src/lib.rs\",\"title\":\"T2\",\"why\":\"\"}],\
             \"item_id\":\"00000000-0000-0000-0000-0000000000a1\",\"options\":[{\
             \"consequence\":\"c\",\"effort\":\"s\",\"follow_up\":\"f\",\"key\":\"a\",\
             \"label\":\"Option A\"}],\"question\":\"Pick one?\",\"recommendation\":null,\
             \"stakes\":\"A late answer blocks the build.\"}"
        );
        assert_ne!(
            dossier_digest16(&d).unwrap(),
            dossier_digest16(&sample()).unwrap()
        );
        // The stored JSON reads back as the same dossier.
        let back: Dossier = serde_json::from_value(serde_json::to_value(&d).unwrap()).unwrap();
        assert_eq!(back, d);
    }

    fn entry(kind: &str) -> DossierContext {
        DossierContext {
            kind: kind.to_string(),
            reference: "r".to_string(),
            title: "t".to_string(),
            excerpt: String::new(),
            why: String::new(),
            claim_id: None,
        }
    }

    fn refused_on(stakes: Option<String>, context: Vec<DossierContext>) -> Option<String> {
        let mut d = input(sample_input());
        d.stakes = stakes;
        d.context = context;
        match dossier_from_input(Uuid::nil(), d) {
            Ok(_) => None,
            Err(DocketError::Invalid { field, .. }) => Some(field),
            Err(other) => panic!("expected Invalid, got {other:?}"),
        }
    }

    /// The caps admit the largest measured import data (16 entries, a
    /// 1,000-character excerpt, 256-character ref / title / why, 500
    /// characters of stakes, blank excerpt and why) and each cap itself;
    /// one more is refused on its field.
    #[test]
    fn stakes_and_context_are_capped_on_their_field() {
        let wide = |n: usize| "é".repeat(n);
        let big = |e: usize, f: usize| DossierContext {
            kind: "arch_review".to_string(),
            reference: wide(f),
            title: wide(f),
            excerpt: wide(e),
            why: wide(f),
            claim_id: Some(Uuid::nil()),
        };
        assert_eq!(
            refused_on(Some(wide(500)), vec![big(1_000, 256); 16]),
            None,
            "the measured import data"
        );
        assert_eq!(
            refused_on(
                Some(wide(MAX_STAKES_CHARS)),
                vec![big(MAX_CONTEXT_EXCERPT_CHARS, MAX_CONTEXT_FIELD_CHARS); MAX_CONTEXT_ENTRIES]
            ),
            None,
            "every cap itself"
        );
        assert_eq!(
            refused_on(Some(wide(MAX_STAKES_CHARS + 1)), vec![]).as_deref(),
            Some("dossier.stakes")
        );
        assert_eq!(
            refused_on(None, vec![entry("doc"); MAX_CONTEXT_ENTRIES + 1]).as_deref(),
            Some("dossier.context")
        );
        let over = |f: fn(&mut DossierContext)| {
            let mut e = entry("pr");
            f(&mut e);
            refused_on(None, vec![entry("doc"), e])
        };
        assert_eq!(
            over(|e| e.excerpt = "x".repeat(MAX_CONTEXT_EXCERPT_CHARS + 1)).as_deref(),
            Some("dossier.context[1].excerpt")
        );
        assert_eq!(
            over(|e| e.reference = "x".repeat(MAX_CONTEXT_FIELD_CHARS + 1)).as_deref(),
            Some("dossier.context[1].ref")
        );
        assert_eq!(
            over(|e| e.title = "x".repeat(MAX_CONTEXT_FIELD_CHARS + 1)).as_deref(),
            Some("dossier.context[1].title")
        );
        assert_eq!(
            over(|e| e.why = "x".repeat(MAX_CONTEXT_FIELD_CHARS + 1)).as_deref(),
            Some("dossier.context[1].why")
        );
        assert_eq!(
            over(|e| e.reference = " ".to_string()).as_deref(),
            Some("dossier.context[1].ref")
        );
        assert_eq!(
            over(|e| e.title = String::new()).as_deref(),
            Some("dossier.context[1].title")
        );
    }

    /// `kind` is exactly graph, code, doc, pr or arch_review.
    #[test]
    fn a_context_kind_outside_the_five_is_refused() {
        for kind in CONTEXT_KINDS {
            assert_eq!(refused_on(None, vec![entry(kind)]), None, "{kind}");
        }
        for kind in ["", "Graph", "arch-review", "issue", " code"] {
            assert_eq!(
                refused_on(None, vec![entry("doc"), entry(kind)]).as_deref(),
                Some("dossier.context[1].kind"),
                "{kind:?}"
            );
        }
        // An unknown key in an entry is refused by the body's shape.
        let mut v = sample_input();
        v.as_object_mut().unwrap().insert(
            "context".into(),
            serde_json::json!([{"kind": "doc", "ref": "r", "title": "t", "url": "u"}]),
        );
        assert!(serde_json::from_value::<DossierInput>(v).is_err());
    }

    #[test]
    fn ruling_content_is_the_contract_shape() {
        let id = Uuid::parse_str("00000000-0000-0000-0000-0000000000a1").unwrap();
        assert_eq!(
            ruling_content(id, "a", "because"),
            "Ruling on 00000000-0000-0000-0000-0000000000a1: a. because"
        );
    }

    #[test]
    fn ruled_at_is_normalized_to_utc_micros() {
        let now = Utc::now();
        assert_eq!(
            normalize_ruled_at(Some("2026-01-02T03:04:05+01:00"), now).unwrap(),
            "2026-01-02T02:04:05.000000Z"
        );
        assert!(normalize_ruled_at(Some("yesterday"), now).is_err());
    }

    #[test]
    fn same_instant_compares_times_not_text() {
        assert!(same_instant(
            "2025-03-04T05:06:07.000000Z",
            "2025-03-04T06:06:07+01:00"
        ));
        assert!(!same_instant(
            "2025-03-04T05:06:07.000000Z",
            "2025-03-04T05:06:07.000001Z"
        ));
        assert!(!same_instant("not a time", "not a time"));
    }

    /// A far-future `ruled_at` would pin a ruling as current; clock skew is
    /// tolerated.
    #[test]
    fn a_future_ruled_at_is_refused() {
        let now = DateTime::parse_from_rfc3339("2026-06-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert!(normalize_ruled_at(Some("2026-06-01T00:04:59Z"), now).is_ok());
        assert!(normalize_ruled_at(Some("2026-06-01T00:05:01Z"), now).is_err());
        assert!(normalize_ruled_at(Some("2999-01-01T00:00:00Z"), now).is_err());
    }

    #[test]
    fn choice_and_note_bounds() {
        let ok = RecordRulingRequest {
            group_id: Uuid::nil(),
            choice: "é".repeat(MAX_CHOICE_CHARS),
            note: "n".repeat(MAX_NOTE_BYTES),
            ruled_at: None,
            option_label: Some("é".repeat(MAX_OPTION_LABEL_CHARS)),
            legacy_claim_ids: vec![],
        };
        assert!(validate_ruling(&ok).is_ok());
        let mut long = ok.clone();
        long.choice.push('x');
        assert!(validate_ruling(&long).is_err());
        let mut blank = ok.clone();
        blank.choice = "  ".to_string();
        assert!(validate_ruling(&blank).is_err());
        let mut big = ok.clone();
        big.note.push('x');
        assert!(validate_ruling(&big).is_err());
        let mut long_label = ok.clone();
        long_label.option_label.as_mut().unwrap().push('x');
        assert!(validate_ruling(&long_label).is_err());
        let mut blank_label = ok;
        blank_label.option_label = Some(" ".repeat(MAX_OPTION_LABEL_CHARS + 1));
        assert!(validate_ruling(&blank_label).is_ok(), "blank is absent");
    }

    fn labels(ls: &[&str]) -> Vec<String> {
        ls.iter().map(|l| (*l).to_string()).collect()
    }

    #[test]
    fn a_dossier_may_go_on_any_question_labelled_claim() {
        // Broader than the docket: a decision-only claim is not an item, but
        // a dossier is how a real question without `backlog` gets on it.
        assert!(is_dossier_eligible(&labels(&["decision"])));
        assert!(is_dossier_eligible(&labels(&["x", "graph_conflict"])));
        assert!(is_dossier_eligible(&labels(&[
            "decision-needed",
            "resolved"
        ])));
        assert!(is_dossier_eligible(&labels(&["decision", "backlog"])));
        assert!(is_dossier_eligible(&labels(&[DOCKET_LABEL])));
        assert!(!is_dossier_eligible(&labels(&["backlog"])));
        assert!(!is_dossier_eligible(&labels(&[])));
    }

    #[test]
    fn a_ruling_claim_takes_no_dossier() {
        assert!(!is_dossier_eligible(&labels(&[
            "decision",
            OPERATOR_RULING_LABEL
        ])));
        assert!(!is_dossier_eligible(&labels(&[OPERATOR_RULING_LABEL])));
    }

    #[test]
    fn a_decision_record_still_takes_a_dossier_that_never_lists_it() {
        // Dossier eligibility is unchanged for it; the docket predicate
        // excludes `decision-record` before any term, dossier included.
        assert!(is_dossier_eligible(&labels(&[
            "decision",
            "backlog",
            DECISION_RECORD_LABEL
        ])));
        let p = epigraph_db::repos::rulings_docket::item_predicate();
        let exclusion = p
            .find("AND NOT c.labels && ARRAY['operator-ruling', 'decision-record']::text[]")
            .expect("the exclusion");
        let dossier_term = p.find("SELECT 1 FROM claims d").expect("the dossier term");
        assert!(exclusion < dossier_term, "{p}");
    }

    #[test]
    fn filed_decision_items_pass_the_docket_predicate_by_their_labels() {
        // `docket_file_item_with_dossier` files with these labels; they must be
        // term 2 of the docket predicate (decision AND backlog), so a filed
        // item is listed and can be ruled on.
        let filed = labels(&DECISION_ITEM_LABELS);
        assert!(filed.iter().any(|l| l == "decision"));
        assert!(filed
            .iter()
            .any(|l| l == epigraph_db::repos::rulings_docket::BACKLOG_LABEL));
        let predicate = epigraph_db::repos::rulings_docket::item_predicate();
        assert!(
            predicate.contains("c.labels @> ARRAY['decision', 'backlog']::text[]"),
            "{predicate}"
        );
        assert!(is_dossier_eligible(&filed));
    }

    #[test]
    fn the_docket_predicate_excludes_records_and_admits_each_term() {
        let p = epigraph_db::repos::rulings_docket::item_predicate();
        // The exclusions, before any term.
        assert!(
            p.contains("AND NOT c.labels && ARRAY['operator-ruling', 'decision-record']::text[]"),
            "{p}"
        );
        // Terms 1 and 3; `decision` is NOT among them on its own.
        assert!(
            p.contains("(c.labels && ARRAY['docket', 'decision-needed', 'graph_conflict']::text[]"),
            "{p}"
        );
        // Terms 4 and 5: group-visible, current companions, viewer-spliced.
        for (alias, label, key) in [
            ("d", RULING_DOSSIER_LABEL, "dossier"),
            ("r", OPERATOR_RULING_LABEL, "ruling"),
        ] {
            assert!(
                p.contains(&format!("{alias}.labels @> ARRAY['{label}']::text[]")),
                "{p}"
            );
            assert!(p.contains(&format!("{alias}.visibility = 'group'")), "{p}");
            assert!(
                p.contains(&format!(
                    "lower({alias}.properties -> '{key}' ->> 'item_id') = c.id::text"
                )),
                "{p}"
            );
            assert!(p.contains(&format!("/* {{VISIBILITY:{alias}}} */")), "{p}");
        }
        // The item's own visibility is the caller's: each splicing read
        // carries `/* {VISIBILITY:c} */` in its own body (visibility_lint).
        assert!(!p.contains("VISIBILITY:c"), "{p}");
    }

    #[test]
    fn the_gate_and_the_read_name_the_same_ruling_label() {
        assert_eq!(
            OPERATOR_RULING_LABEL,
            epigraph_db::repos::rulings_docket::RULING_LABEL
        );
        assert_eq!(
            RULING_DOSSIER_LABEL,
            epigraph_db::repos::rulings_docket::DOSSIER_LABEL
        );
    }

    fn decision() -> DecisionDossier {
        let opt = |k: &str| DossierOption {
            key: k.to_string(),
            label: format!("Option {k}"),
            consequence: "c".to_string(),
            effort: "s".to_string(),
            follow_up: "f".to_string(),
        };
        DecisionDossier {
            question: "Pick one?".to_string(),
            background: "Why we ask.".to_string(),
            stakes: "A late answer blocks the build.".to_string(),
            options: vec![opt("a"), opt("b")],
            recommendation: DossierRecommendation {
                option_key: "b".to_string(),
                rationale: "cheaper".to_string(),
            },
            evidence: vec![Uuid::nil().to_string(), Uuid::nil().to_string()],
            cluster: None,
            context: Vec::new(),
        }
    }

    /// Stakes and context are the stored dossier's own fields; evidence is
    /// folded into the background, so the docket read and the Explorer show
    /// it.
    #[test]
    fn a_complete_decision_dossier_stores_stakes_and_context_and_folds_evidence() {
        let item = Uuid::parse_str("00000000-0000-0000-0000-0000000000a1").unwrap();
        let mut input = decision();
        input.context = vec![entry("code")];
        let (d, evidence) = decision_dossier(item, input).unwrap();
        assert_eq!(evidence, vec![Uuid::nil()]);
        assert_eq!(
            d.background,
            format!("Why we ask.\n\nEvidence: {}", Uuid::nil())
        );
        assert_eq!(d.stakes.as_deref(), Some("A late answer blocks the build."));
        assert_eq!(d.context, vec![entry("code")]);
        assert_eq!(d.item_id, item);
        assert_eq!(d.recommendation.unwrap().option_key, "b");
    }

    /// The MCP dossier takes the same stakes and context bounds as the HTTP
    /// one.
    #[test]
    fn a_decision_dossier_has_the_stakes_and_context_bounds() {
        let field_of = |d: DecisionDossier| match decision_dossier(Uuid::nil(), d) {
            Err(DocketError::Invalid { field, .. }) => field,
            other => panic!("expected Invalid, got {other:?}"),
        };
        let mut d = decision();
        d.stakes = "s".repeat(MAX_STAKES_CHARS + 1);
        assert_eq!(field_of(d), "dossier.stakes");
        let mut d = decision();
        d.context = vec![entry("doc"); MAX_CONTEXT_ENTRIES + 1];
        assert_eq!(field_of(d), "dossier.context");
        let mut d = decision();
        d.context = vec![entry("issue")];
        assert_eq!(field_of(d), "dossier.context[0].kind");
    }

    #[test]
    fn an_incomplete_decision_dossier_is_refused_on_its_field() {
        let item = Uuid::nil();
        let field_of = |d: DecisionDossier| match decision_dossier(item, d) {
            Err(DocketError::Invalid { field, .. }) => field,
            other => panic!("expected Invalid, got {other:?}"),
        };
        let mut d = decision();
        d.stakes = " ".to_string();
        assert_eq!(field_of(d), "dossier.stakes");
        let mut d = decision();
        d.background = String::new();
        assert_eq!(field_of(d), "dossier.background");
        let mut d = decision();
        d.options.truncate(1);
        assert_eq!(field_of(d), "dossier.options");
        let mut d = decision();
        d.options[1].effort = String::new();
        assert_eq!(field_of(d), "dossier.options[1].effort");
        let mut d = decision();
        d.options[1].key = "a".to_string();
        d.recommendation.option_key = "a".to_string();
        assert_eq!(field_of(d), "dossier.options[1].key");
        let mut d = decision();
        d.recommendation.option_key = "z".to_string();
        assert_eq!(field_of(d), "dossier.recommendation.option_key");
        let mut d = decision();
        d.recommendation.rationale = String::new();
        assert_eq!(field_of(d), "dossier.recommendation.rationale");
        let mut d = decision();
        d.evidence = (0..=MAX_EVIDENCE_IDS as u128)
            .map(|n| Uuid::from_u128(n).to_string())
            .collect();
        assert_eq!(field_of(d), "dossier.evidence");
        let mut d = decision();
        d.evidence = vec!["not-a-uuid".to_string()];
        assert_eq!(field_of(d), "dossier.evidence[0]");
        let mut d = decision();
        d.evidence = Vec::new();
        assert_eq!(field_of(d), "dossier.evidence");
    }

    /// The cap counts DISTINCT ids: repeats of one id are one citation,
    /// however many there are, and the 51st distinct id is refused.
    #[test]
    fn evidence_is_capped_on_distinct_ids() {
        let mut d = decision();
        d.evidence = vec![Uuid::nil().to_string(); 10 * MAX_EVIDENCE_IDS];
        let (_, evidence) = decision_dossier(Uuid::nil(), d).unwrap();
        assert_eq!(evidence, vec![Uuid::nil()]);
        let mut d = decision();
        d.evidence = (1..=MAX_EVIDENCE_IDS as u128)
            .map(|n| Uuid::from_u128(n).to_string())
            .chain(std::iter::once(Uuid::from_u128(1).to_string()))
            .collect();
        let (_, evidence) = decision_dossier(Uuid::nil(), d).unwrap();
        assert_eq!(evidence.len(), MAX_EVIDENCE_IDS);
        let mut d = decision();
        d.evidence = (1..=MAX_EVIDENCE_IDS as u128 + 1)
            .map(|n| Uuid::from_u128(n).to_string())
            .collect();
        assert!(matches!(
            decision_dossier(Uuid::nil(), d),
            Err(DocketError::Invalid { ref field, .. }) if field == "dossier.evidence"
        ));
    }
}
