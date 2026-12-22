//! `/claim/{id}/{challenge,labels,supersede}`: the three claim actions a
//! signed-in person can take (backlog d1b2a385, operator answer 2026-12-22).
//! Everything else about a claim stays read-only here. All of it is off (403)
//! unless `EPIGRAPH_EXPLORER_CLAIM_WRITES` is set.
//!
//! - `GET` shows the action's form. Browsing sessions are read-only, so a
//!   session without a live write grant is first sent to `GET /auth/step-up`,
//!   which asks for `claims:write` for this session and comes back.
//! - `POST` without a `step` checks the form and answers with a confirmation
//!   page that shows exactly what will be sent, by which account, and who
//!   will see and own it. Nothing is written. The checked write is kept here
//!   ([`PendingWrites`]) under a random token.
//! - `POST step=confirm` takes that entry (once, and only for the session,
//!   claim and action it was made for), reads the claim again and applies the
//!   preview's checks to it, then sends the entry as stored: the browser
//!   cannot change what was confirmed, and a claim that is not the one that
//!   was shown ([`Seen`]) is not written to. `step=edit` goes back to the
//!   form.
//!
//! Taking the entry uses it up, whatever follows: a refused confirmation is
//! started again from the form, so one preview can never send twice.
//!
//! Every POST checks, in order: same Origin, a real session (not the dev
//! bearer), a live write grant, the grant's CSRF token. Ownership is the
//! kernel's decision: the call carries the person's own token
//! ([`crate::upstream::claim_write`]) and a refusal is shown as it came.
//! Every page sends `frame-ancestors 'none'` and `no-store`. Logs carry the
//! action and the status, never the text.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use askama::Template;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, FromRequestParts, Path, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, MethodRouter};
use axum::Router;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::auth::oauth::token_agent_id;
use crate::auth::session::random_token;
use crate::auth::{require_same_origin, PageCtx, SessionId, SignedIn, WriteGrant};
use crate::error::{not_found_as, AppError};
use crate::pages::core::parse_claim_id;
use crate::pages::entities::present::{fmt_time, short_id};
use crate::pages::step_up::{ask_for_grant, drop_grant, live_grant, unframeable};
use crate::state::AppState;
use crate::ttl::TtlMap;
use crate::upstream::claim_write::{send, ClaimAction, ClaimWrite, ClaimWriteOutcome};
use crate::upstream::{truncate_chars, ClaimResponse};
use crate::view::render;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/claim/{id}/challenge", page(ClaimAction::Challenge))
        .route("/claim/{id}/labels", page(ClaimAction::Label))
        .route("/claim/{id}/supersede", page(ClaimAction::Supersede))
}

/// The off switch. An extractor, and first in both handlers, so that when the
/// actions are off nothing is read, asked for or sent for anyone.
struct TurnedOn;

impl FromRequestParts<AppState> for TurnedOn {
    type Rejection = AppError;

    async fn from_request_parts(_: &mut Parts, state: &AppState) -> Result<Self, AppError> {
        if state.config.claim_writes {
            Ok(Self)
        } else {
            Err(AppError::Forbidden(TURNED_OFF.into()))
        }
    }
}

fn page(action: ClaimAction) -> MethodRouter<AppState> {
    get(
        move |_: TurnedOn,
              State(state): State<AppState>,
              user: SignedIn,
              Path(raw): Path<String>| async move { show(&state, user, &raw, action).await },
    )
    .post(
        move |_: TurnedOn,
              State(state): State<AppState>,
              headers: HeaderMap,
              user: SignedIn,
              Path(raw): Path<String>,
              body: Bytes| async move {
            submit(&state, &headers, user, &raw, action, &body).await
        },
    )
    .layer(DefaultBodyLimit::max(max_form_bytes(action)))
}

/// Room for the longest accepted text with every byte percent-encoded.
const fn max_form_bytes(action: ClaimAction) -> usize {
    match action {
        ClaimAction::Challenge => 128 * 1024,
        ClaimAction::Label => 64 * 1024,
        ClaimAction::Supersede => 320 * 1024,
    }
}

// ---- limits and texts ------------------------------------------------------------

/// The API's own limits, checked here so the person keeps their text.
const MAX_CONTENT_BYTES: usize = 65_536;
const MAX_REASON_BYTES: usize = 32_768;
/// Stricter than the API: one form is not a bulk editor.
const MAX_LABELS: usize = 50;
const MAX_LABEL_CHARS: usize = 200;
/// Longest claim text quoted above a form.
const QUOTE_CHARS: usize = 4_000;

/// `(value, label)`: the API's challenge types.
const CHALLENGE_TYPES: [(&str, &str); 5] = [
    ("insufficient_evidence", "Insufficient evidence"),
    ("outdated_evidence", "Outdated evidence"),
    ("flawed_methodology", "Flawed methodology"),
    ("contradicting_evidence", "Contradicting evidence"),
    ("factual_error", "Factual error"),
];

const TURNED_OFF: &str = "Changing claims from the Explorer is turned off.";
const NEEDS_SESSION: &str =
    "Changing a claim needs a signed-in session of your own; this one cannot write.";
const GRANT_GONE: &str = "Your permission to write has expired or was withdrawn. \
     Nothing was sent. Start again: EpiGraph will ask you to grant it.";
const BAD_CSRF: &str = "This form has expired or did not come from this page. Nothing was \
     sent. Open the form again.";
const NOT_PENDING: &str = "This confirmation has expired, was already used, or was dropped \
     because you opened several newer ones. If you pressed Confirm before, check the claim \
     first: the change may already be made.";
const UNKNOWN: &str = "EpiGraph did not answer, so we cannot tell whether the change was made. \
     Check the claim before you try again.";
const CONTENT_CHANGED: &str = "The claim's text has changed since you reviewed this. Nothing \
     was sent. Start again from the current text.";
const ENCRYPTED_SINCE: &str = "The claim has been encrypted since you reviewed this. Nothing \
     was sent. Start again if you still want to do this.";
const TRUTH_CHANGED: &str = "The claim's truth value has changed since you reviewed this. \
     Nothing was sent. Start again from the current value.";
const SAME_CHALLENGE: &str = "You already have an open challenge on this claim with the same \
     type and explanation. Check it before you confirm this one.";
const NOT_OWNER: &str = "Only people who can write for the group that owns this claim can \
     do this.";

const fn title(action: ClaimAction) -> &'static str {
    match action {
        ClaimAction::Challenge => "Challenge this claim",
        ClaimAction::Label => "Edit labels",
        ClaimAction::Supersede => "Supersede this claim",
    }
}

/// What confirming does, on the form and the confirmation page.
const fn effect(action: ClaimAction) -> &'static str {
    match action {
        ClaimAction::Challenge => "Files a challenge against this claim, as you. The claim's text does not change.",
        ClaimAction::Label => "Changes this claim's labels, as you. Its text does not change.",
        ClaimAction::Supersede => "Creates a new claim, written by you and owned by the same group, and retires this one in its favour. The Explorer cannot undo this.",
    }
}

/// Who will see the write and who will own it, on the confirmation page. The
/// API does not return a claim's visibility or owner, so this states its rule
/// for each case (`ChallengeAdmission` in epigraph-db for a challenge) and not
/// which case applies.
const fn reach(action: ClaimAction) -> &'static str {
    match action {
        ClaimAction::Challenge => "On a public claim, anyone can read this challenge. If you cannot write for the claim's team, your own group will own it. Otherwise the challenge has the same visibility and team as the claim.",
        ClaimAction::Label => "Anyone who can read the claim can see its labels. Its visibility and team do not change.",
        ClaimAction::Supersede => "The new claim has the same visibility and team as the current claim.",
    }
}

const fn confirm_label(action: ClaimAction) -> &'static str {
    match action {
        ClaimAction::Challenge => "Confirm challenge",
        ClaimAction::Label => "Confirm label changes",
        ClaimAction::Supersede => "Confirm supersession",
    }
}

// ---- writes waiting for confirmation ----------------------------------------------

const PENDING_TTL: Duration = Duration::from_secs(10 * 60);
/// Only a session with a write grant can add one, so this is a memory bound.
const MAX_PENDING: usize = 200;
/// Per person: beyond it their own oldest goes, never someone else's.
const MAX_PENDING_EACH: usize = 5;

/// Whose cap an entry counts against: the person, across all their sessions,
/// or the session when its token does not say who that is.
#[derive(Clone, PartialEq, Eq)]
enum Owner {
    Person(Uuid),
    Session(SessionId),
}

/// The claim as the preview showed it.
#[derive(Clone, PartialEq)]
struct Seen {
    /// SHA-256 of the text; of the sealed text too when it is encrypted.
    text: [u8; 32],
    encrypted: bool,
    truth_value: Option<f64>,
}

impl Seen {
    fn of(claim: &ClaimResponse) -> Self {
        let mut text = Sha256::new_with_prefix(claim.content.as_bytes());
        if let Some(sealed) = &claim.encrypted_content {
            text.update([0]);
            text.update(sealed.as_bytes());
        }
        Self {
            text: text.finalize().into(),
            encrypted: claim.encrypted_content.is_some(),
            truth_value: claim.truth_value,
        }
    }

    /// Why a write previewed on this claim must not go to `now`, if it must
    /// not. The truth value counts for a supersession only: the form offers
    /// it for editing, and the other two do not touch it.
    fn changed(&self, now: &Self, action: ClaimAction) -> Option<&'static str> {
        if now.encrypted && !self.encrypted {
            Some(ENCRYPTED_SINCE)
        } else if now.text != self.text {
            Some(CONTENT_CHANGED)
        } else if action == ClaimAction::Supersede && now.truth_value != self.truth_value {
            Some(TRUTH_CHANGED)
        } else {
            None
        }
    }
}

#[derive(Clone)]
struct Pending {
    owner: Owner,
    session: SessionId,
    claim: Uuid,
    seen: Seen,
    write: ClaimWrite,
}

/// Checked writes that have been previewed but not confirmed, by token.
/// In memory only: a restart drops them, and nothing was sent.
#[derive(Clone, Default)]
pub struct PendingWrites(TtlMap<String, Pending>);

impl PendingWrites {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn purge_expired(&self) -> usize {
        self.0.purge_expired()
    }

    fn hold(&self, pending: Pending) -> String {
        let token = random_token(32);
        let owner = pending.owner.clone();
        self.0.insert(token.clone(), pending, PENDING_TTL);
        self.0
            .evict_oldest_matching(MAX_PENDING_EACH, |p| p.owner == owner);
        self.0.evict_oldest_beyond(MAX_PENDING);
        token
    }

    /// The write behind `token`, once, if it was previewed by this session
    /// for this claim and action. A mismatch leaves the entry alone.
    fn take(
        &self,
        token: &str,
        session: &SessionId,
        claim: Uuid,
        action: ClaimAction,
    ) -> Option<Pending> {
        let key = token.to_string();
        let held = self.0.get(&key)?;
        if held.session != *session || held.claim != claim || held.write.action() != action {
            return None;
        }
        // `take`, not the clone above: two confirms race for one entry.
        self.0.take(&key)
    }
}

// ---- the form ------------------------------------------------------------------------

/// What the person typed, before it is checked.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Input {
    challenge_type: String,
    explanation: String,
    add: String,
    remove: Vec<String>,
    content: String,
    truth_value: String,
    reason: String,
}

impl Input {
    /// A blank form; supersede starts from the claim as it stands.
    fn starting_from(claim: &ClaimResponse) -> Self {
        Self {
            content: claim.content.clone(),
            truth_value: claim.truth_value.map(|t| t.to_string()).unwrap_or_default(),
            ..Self::default()
        }
    }

    fn from_write(write: ClaimWrite) -> Self {
        let mut i = Self::default();
        match write {
            ClaimWrite::Challenge {
                challenge_type,
                explanation,
            } => {
                i.challenge_type = challenge_type;
                i.explanation = explanation;
            }
            ClaimWrite::Label { add, remove } => {
                i.add = add.join("\n");
                i.remove = remove;
            }
            ClaimWrite::Supersede {
                content,
                truth_value,
                reason,
            } => {
                i.content = content;
                i.truth_value = truth_value.to_string();
                i.reason = reason;
            }
        }
        i
    }

    /// The write this form asks for, or what to correct.
    fn check(&self, action: ClaimAction, claim: &ClaimResponse) -> Result<ClaimWrite, String> {
        match action {
            ClaimAction::Challenge => {
                if !CHALLENGE_TYPES
                    .iter()
                    .any(|(v, _)| *v == self.challenge_type)
                {
                    return Err("Choose what is wrong with the claim.".into());
                }
                text("explanation", &self.explanation, MAX_REASON_BYTES)?;
                Ok(ClaimWrite::Challenge {
                    challenge_type: self.challenge_type.clone(),
                    explanation: self.explanation.clone(),
                })
            }
            ClaimAction::Label => self.check_labels(claim),
            ClaimAction::Supersede => {
                text("new text", &self.content, MAX_CONTENT_BYTES)?;
                text("reason", &self.reason, MAX_REASON_BYTES)?;
                let truth_value = self
                    .truth_value
                    .trim()
                    .parse::<f64>()
                    .ok()
                    .filter(|t| (0.0..=1.0).contains(t))
                    .ok_or("The truth value must be a number from 0 to 1.")?;
                if self.content == lf(&claim.content) && Some(truth_value) == claim.truth_value {
                    return Err("Nothing has changed: edit the text or the truth value.".into());
                }
                Ok(ClaimWrite::Supersede {
                    content: self.content.clone(),
                    truth_value,
                    reason: self.reason.clone(),
                })
            }
        }
    }

    /// Labels to remove are not checked for control characters: they must be
    /// on the claim already, and removing one is how to get rid of it.
    fn check_labels(&self, claim: &ClaimResponse) -> Result<ClaimWrite, String> {
        no_control_characters("list of labels to add", &self.add)?;
        let wanted: BTreeSet<&str> = self
            .add
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        let remove: BTreeSet<&str> = self.remove.iter().map(String::as_str).collect();
        if let Some(l) = wanted.iter().find(|l| remove.contains(**l)) {
            return Err(format!("\"{l}\" is both added and removed."));
        }
        if wanted.iter().any(|l| l.chars().count() > MAX_LABEL_CHARS) {
            return Err(format!(
                "A label can be at most {MAX_LABEL_CHARS} characters long."
            ));
        }
        if wanted.len() > MAX_LABELS {
            return Err(format!("Add at most {MAX_LABELS} labels at a time."));
        }
        let has = |l: &str| claim.labels.iter().any(|c| c == l);
        if remove.iter().any(|l| !has(l)) {
            return Err("A label you chose to remove is no longer on this claim.".into());
        }
        let add: Vec<String> = wanted
            .into_iter()
            .filter(|l| !has(l))
            .map(str::to_string)
            .collect();
        if add.is_empty() && remove.is_empty() {
            return Err("Nothing to change: add a new label or choose one to remove.".into());
        }
        Ok(ClaimWrite::Label {
            add,
            remove: remove.into_iter().map(str::to_string).collect(),
        })
    }
}

fn text(what: &str, value: &str, max: usize) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("The {what} is empty."));
    }
    if value.len() > max {
        return Err(format!(
            "The {what} is {} bytes long; the limit is {max}. Letters outside plain ASCII \
             count two to four bytes each.",
            value.len()
        ));
    }
    no_control_characters(what, value)
}

/// Line breaks and tabs only: no other control character shows on the
/// confirmation page. Runs after [`lf`], so a carriage return
/// here is one that no browser form produced.
fn no_control_characters(what: &str, value: &str) -> Result<(), String> {
    for (i, line) in value.split('\n').enumerate() {
        if let Some(c) = line.chars().find(|c| c.is_control() && *c != '\t') {
            return Err(format!(
                "Line {} of the {what} contains a control character ({}). Retype that line \
                 without it.",
                i + 1,
                code_point(c)
            ));
        }
    }
    Ok(())
}

fn code_point(c: char) -> String {
    format!("U+{:04X}", u32::from(c))
}

/// Characters a reader cannot see: invisible, or changing the direction or
/// the grouping of what is around them. Many are legitimate (a zero-width
/// joiner inside an emoji or a word), so they are listed, not refused.
const fn is_hidden(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}'
        | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{feff}' | '\u{ffa0}' | '\u{fff9}'..='\u{fffb}'
        // Variation selectors, less the two that every emoji keyboard types.
        | '\u{fe00}'..='\u{fe0d}' | '\u{e0100}'..='\u{e01ef}'
        // Tags.
        | '\u{e0000}'..='\u{e007f}')
}

/// The hidden characters of `value` by code point, with how often each
/// occurs; `None` when there are none.
fn hidden(value: &str) -> Option<String> {
    let mut found: BTreeMap<char, usize> = BTreeMap::new();
    for c in value.chars() {
        if is_hidden(c) || (c.is_control() && !matches!(c, '\n' | '\t')) {
            *found.entry(c).or_default() += 1;
        }
    }
    let list: Vec<String> = found
        .into_iter()
        .map(|(c, n)| match n {
            1 => code_point(c),
            _ => format!("{} ({n} times)", code_point(c)),
        })
        .collect();
    (!list.is_empty()).then(|| list.join(", "))
}

/// Browsers send a textarea's line breaks as CRLF; claims are stored with LF.
fn lf(s: &str) -> String {
    s.replace("\r\n", "\n")
}

#[derive(Debug, PartialEq, Eq)]
enum Step {
    Preview,
    Confirm,
    Edit,
}

struct Submission {
    csrf_token: Option<String>,
    step: Step,
    pending: String,
    input: Input,
}

/// Fields are single except `remove` (one checkbox per label): a repeated
/// one means the page did not build this request.
fn parse_form(body: &[u8]) -> Result<Submission, AppError> {
    let bad = || AppError::BadRequest("The form was not sent the way this page sends it.".into());
    let mut fields: std::collections::HashMap<String, String> = Default::default();
    let mut remove = Vec::new();
    for (k, v) in url::form_urlencoded::parse(body) {
        if k == "remove" {
            remove.push(v.into_owned());
        } else if fields.insert(k.into_owned(), v.into_owned()).is_some() {
            return Err(bad());
        }
    }
    let step = match fields.get("step").map(String::as_str) {
        None => Step::Preview,
        Some("confirm") => Step::Confirm,
        Some("edit") => Step::Edit,
        Some(_) => return Err(bad()),
    };
    let mut field = |k: &str| lf(&fields.remove(k).unwrap_or_default());
    Ok(Submission {
        step,
        pending: field("pending"),
        input: Input {
            challenge_type: field("challenge_type"),
            explanation: field("explanation"),
            add: field("add"),
            remove,
            content: field("content"),
            truth_value: field("truth_value"),
            reason: field("reason"),
        },
        csrf_token: fields.remove("csrf_token"),
    })
}

// ---- pages -----------------------------------------------------------------------------

struct TypeOption {
    value: &'static str,
    label: &'static str,
    checked: bool,
}

struct LabelOption {
    label: String,
    removed: bool,
}

/// What every page of an action shows about it.
struct Subject {
    title: &'static str,
    effect: &'static str,
    short: String,
    claim_url: String,
    /// This action's own page.
    action_url: String,
    action: ClaimAction,
}

impl Subject {
    fn new(state: &AppState, claim: Uuid, action: ClaimAction) -> Self {
        Self {
            title: title(action),
            effect: effect(action),
            short: short_id(claim),
            claim_url: state.links.claim(claim),
            action_url: state.links.claim_action(claim, action),
            action,
        }
    }
}

#[derive(Template)]
#[template(path = "claim_write/form.html")]
struct FormPage {
    ctx: PageCtx,
    s: Subject,
    quote: Quote,
    error: Option<String>,
    csrf_token: String,
    grant_until: String,
    input: Input,
    types: Vec<TypeOption>,
    labels: Vec<LabelOption>,
    max_content: usize,
    max_reason: usize,
}

/// The claim's text above a form or a confirmation.
struct Quote {
    text: String,
    /// Set when `text` is only the beginning.
    first: Option<usize>,
    hidden: Option<String>,
}

impl Quote {
    fn of(claim: &ClaimResponse) -> Self {
        let all = claim.content.trim();
        Self {
            text: truncate_chars(all, QUOTE_CHARS),
            first: (all.chars().count() > QUOTE_CHARS).then_some(QUOTE_CHARS),
            hidden: hidden(&lf(all)),
        }
    }
}

/// The signed-in account, which the write will be made as.
struct Account {
    id: Uuid,
    name: Option<String>,
}

/// One value of a write, as sent.
struct Sent {
    label: &'static str,
    value: String,
    /// [`hidden`] characters in `value`.
    hidden: Option<String>,
}

#[derive(Template)]
#[template(path = "claim_write/confirm.html")]
struct ConfirmPage {
    ctx: PageCtx,
    s: Subject,
    quote: Quote,
    sent: Vec<Sent>,
    reach: &'static str,
    account: Option<Account>,
    warning: Option<&'static str>,
    csrf_token: String,
    pending: String,
    confirm_label: &'static str,
}

struct Refused {
    status: u16,
    code: Option<String>,
    reason: String,
    /// Shown when the kernel says the claim is not theirs to change.
    note: Option<&'static str>,
    challenge_url: Option<String>,
}

enum Outcome {
    Done { new_claim_url: Option<String> },
    Refused(Refused),
    Notice(String),
}

#[derive(Template)]
#[template(path = "claim_write/result.html")]
struct ResultPage {
    ctx: PageCtx,
    s: Subject,
    heading: &'static str,
    outcome: Outcome,
    /// What was entered or sent, so refused text is not lost.
    sent: Vec<Sent>,
}

fn row(label: &'static str, value: &str) -> Sent {
    Sent {
        label,
        value: value.to_string(),
        hidden: hidden(value),
    }
}

fn challenge_label(challenge_type: &str) -> &str {
    CHALLENGE_TYPES
        .iter()
        .find(|(v, _)| *v == challenge_type)
        .map_or(challenge_type, |(_, l)| l)
}

/// What was typed into a form that could not be checked, so it is not lost.
fn typed_view(input: &Input, action: ClaimAction) -> Vec<Sent> {
    let mut rows = match action {
        ClaimAction::Challenge => vec![
            row("Challenge", challenge_label(&input.challenge_type)),
            row("Explanation", &input.explanation),
        ],
        ClaimAction::Label => {
            let remove = input.remove.iter().map(|l| row("Remove label", l));
            std::iter::once(row("Add labels", &input.add))
                .chain(remove)
                .collect()
        }
        ClaimAction::Supersede => vec![
            row("New text", &input.content),
            row("Truth value", &input.truth_value),
            row("Reason", &input.reason),
        ],
    };
    rows.retain(|r| !r.value.trim().is_empty());
    rows
}

fn sent_view(write: &ClaimWrite) -> Vec<Sent> {
    match write {
        ClaimWrite::Challenge {
            challenge_type,
            explanation,
        } => vec![
            row("Challenge", challenge_label(challenge_type)),
            row("Explanation", explanation),
        ],
        ClaimWrite::Label { add, remove } => add
            .iter()
            .map(|l| row("Add label", l))
            .chain(remove.iter().map(|l| row("Remove label", l)))
            .collect(),
        ClaimWrite::Supersede {
            content,
            truth_value,
            reason,
        } => vec![
            row("New text", content),
            row("Truth value", &truth_value.to_string()),
            row("Reason", reason),
        ],
    }
}

fn form_page(
    ctx: PageCtx,
    s: Subject,
    grant: &WriteGrant,
    claim: &ClaimResponse,
    input: Input,
    error: Option<String>,
) -> Result<Response, AppError> {
    let status = if error.is_some() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    let page = FormPage {
        ctx,
        s,
        quote: Quote::of(claim),
        error,
        csrf_token: grant.csrf_token().to_string(),
        grant_until: fmt_time(Some(&grant.expires_at().to_rfc3339())),
        types: CHALLENGE_TYPES
            .iter()
            .map(|(value, label)| TypeOption {
                value,
                label,
                checked: input.challenge_type == *value,
            })
            .collect(),
        labels: claim
            .labels
            .iter()
            .map(|l| LabelOption {
                label: l.clone(),
                removed: input.remove.contains(l),
            })
            .collect(),
        input,
        max_content: MAX_CONTENT_BYTES,
        max_reason: MAX_REASON_BYTES,
    };
    Ok(unframeable(render(&page)?, status))
}

/// The claim, read with the READ token: what this person can see. Refused
/// unless the action can be taken on it as it stands now, so the form, the
/// preview and the confirmation apply the same checks.
async fn read_claim(
    state: &AppState,
    user: &SignedIn,
    id: Uuid,
    action: ClaimAction,
) -> Result<ClaimResponse, AppError> {
    let api = user.api(state);
    // Only the history says whether this version is the current one.
    let history = api
        .claim_versions(id)
        .await
        .map_err(not_found_as("claim"))?;
    if !history
        .versions
        .iter()
        .any(|v| v.claim_id == id && v.is_current)
    {
        return Err(AppError::BadRequest(
            "This claim has been retired or replaced, so it can no longer be changed. \
             Its version history shows what came after it."
                .into(),
        ));
    }
    let claim = api.claim(id).await.map_err(not_found_as("claim"))?;
    // An encrypted claim cannot be superseded from the Explorer.
    if action == ClaimAction::Supersede && claim.encrypted_content.is_some() {
        return Err(AppError::BadRequest(
            "This claim is encrypted; it cannot be superseded from the Explorer.".into(),
        ));
    }
    Ok(claim)
}

/// The account behind a session's token, named as well as the API allows: a
/// name it does not give leaves the id, and a token without one leaves nothing.
async fn account(state: &AppState, user: &SignedIn, me: Option<Uuid>) -> Option<Account> {
    let id = me?;
    let name = match user.api(state).agent_detail(id).await {
        Ok(a) => a.display_name.filter(|n| !n.trim().is_empty()),
        Err(e) => {
            tracing::debug!(error = %e, "the signed-in account's name is unavailable");
            None
        }
    };
    Some(Account { id, name })
}

/// Whether this person already has an open challenge on this claim that says
/// the same thing, as after an unanswered Confirm. A warning only, so an
/// unreadable list reads as "no".
async fn already_challenged(
    state: &AppState,
    user: &SignedIn,
    me: Option<Uuid>,
    claim: Uuid,
    write: &ClaimWrite,
) -> bool {
    let (
        Some(me),
        ClaimWrite::Challenge {
            challenge_type,
            explanation,
        },
    ) = (me, write)
    else {
        return false;
    };
    match user.api(state).claim_challenges(claim).await {
        Ok(list) => list.challenges.iter().any(|c| {
            c.challenger_id == Some(me)
                && matches!(c.state.as_str(), "pending" | "under_review")
                && c.challenge_type == *challenge_type
                && c.explanation == *explanation
        }),
        Err(e) => {
            tracing::debug!(error = %e, "the claim's challenges are unavailable");
            false
        }
    }
}

// ---- handlers ----------------------------------------------------------------------------

async fn show(
    state: &AppState,
    user: SignedIn,
    raw: &str,
    action: ClaimAction,
) -> Result<Response, AppError> {
    let id = parse_claim_id(raw)?;
    let Some(grant) = live_grant(state, &user, NEEDS_SESSION)? else {
        return ask_for_grant(state, &state.links.claim_action(id, action));
    };
    let claim = read_claim(state, &user, id, action).await?;
    let input = Input::starting_from(&claim);
    let subject = Subject::new(state, id, action);
    form_page(user.ctx, subject, &grant, &claim, input, None)
}

async fn submit(
    state: &AppState,
    headers: &HeaderMap,
    user: SignedIn,
    raw: &str,
    action: ClaimAction,
    body: &[u8],
) -> Result<Response, AppError> {
    // 1. Our own page posted this.
    require_same_origin(state, headers)?;
    let id = parse_claim_id(raw)?;
    let result = |heading, status, outcome, sent| -> Result<Response, AppError> {
        let html = render(&ResultPage {
            ctx: user.ctx.clone(),
            s: Subject::new(state, id, action),
            heading,
            outcome,
            sent,
        })?;
        Ok(unframeable(html, status))
    };
    // 2. A real session holding a live write grant (step-up done).
    let (Some(grant), Some(session)) = (
        live_grant(state, &user, NEEDS_SESSION)?,
        user.auth.session_id(),
    ) else {
        return result(
            "Permission needed",
            StatusCode::FORBIDDEN,
            Outcome::Notice(GRANT_GONE.into()),
            Vec::new(),
        );
    };
    // 3. The CSRF token minted with that grant.
    let form = parse_form(body)?;
    if !grant.csrf_matches(form.csrf_token.as_deref()) {
        tracing::warn!(
            action = action.slug(),
            "claim action refused: CSRF token missing or wrong"
        );
        return Err(AppError::Forbidden(BAD_CSRF.into()));
    }
    // The claim cannot be read or written to: the answer keeps the text.
    let unusable = |e: AppError, text: Vec<Sent>| -> Result<Response, AppError> {
        if matches!(e, AppError::Unauthorized | AppError::SessionExpired) {
            return Err(e);
        }
        tracing::info!(
            action = action.slug(),
            kind = e.kind(),
            "claim action refused: the claim cannot be used"
        );
        let why = format!("{} Nothing was sent.", e.public_message());
        result("Nothing was sent", e.status(), Outcome::Notice(why), text)
    };
    // 4. Check and preview: nothing is written.
    if form.step == Step::Preview {
        let claim = match read_claim(state, &user, id, action).await {
            Ok(claim) => claim,
            Err(e) => return unusable(e, typed_view(&form.input, action)),
        };
        let subject = Subject::new(state, id, action);
        let write = match form.input.check(action, &claim) {
            Ok(write) => write,
            Err(why) => return form_page(user.ctx, subject, &grant, &claim, form.input, Some(why)),
        };
        // The step-up only accepts a grant for the session's own account, so
        // the read token names who the write will be made as.
        let me = user.auth.bearer().and_then(token_agent_id);
        let (account, repeated) = tokio::join!(
            account(state, &user, me),
            already_challenged(state, &user, me, id, &write)
        );
        let page = ConfirmPage {
            s: subject,
            quote: Quote::of(&claim),
            sent: sent_view(&write),
            reach: reach(action),
            account,
            warning: repeated.then_some(SAME_CHALLENGE),
            csrf_token: grant.csrf_token().to_string(),
            pending: state.claim_writes.hold(Pending {
                owner: me.map_or_else(|| Owner::Session(session.clone()), Owner::Person),
                session: session.clone(),
                claim: id,
                seen: Seen::of(&claim),
                write,
            }),
            confirm_label: confirm_label(action),
            ctx: user.ctx.clone(),
        };
        return Ok(unframeable(render(&page)?, StatusCode::OK));
    }
    // 5. The write this session previewed for this claim and action, once.
    let Some(held) = state.claim_writes.take(&form.pending, session, id, action) else {
        return result(
            "Nothing was sent",
            StatusCode::CONFLICT,
            Outcome::Notice(NOT_PENDING.into()),
            Vec::new(),
        );
    };
    if form.step == Step::Edit {
        let claim = match read_claim(state, &user, id, action).await {
            Ok(claim) => claim,
            Err(e) => return unusable(e, sent_view(&held.write)),
        };
        let subject = Subject::new(state, id, action);
        let input = Input::from_write(held.write);
        return form_page(user.ctx, subject, &grant, &claim, input, None);
    }
    // 6. The claim as it is now, under the preview's checks. The entry is
    //    already used up, so a refusal here means starting again.
    let sent = sent_view(&held.write);
    let now = match read_claim(state, &user, id, action).await {
        Ok(claim) => claim,
        Err(e) => return unusable(e, sent),
    };
    if let Some(why) = held.seen.changed(&Seen::of(&now), action) {
        return result(
            "Nothing was sent",
            StatusCode::CONFLICT,
            Outcome::Notice(why.into()),
            sent,
        );
    }
    // 7. The grant again: signing out while the claim was being read ends it.
    let still = live_grant(state, &user, NEEDS_SESSION)?;
    if !still.is_some_and(|g| g.csrf_matches(Some(grant.csrf_token()))) {
        return result(
            "Permission needed",
            StatusCode::FORBIDDEN,
            Outcome::Notice(GRANT_GONE.into()),
            sent,
        );
    }
    // 8. The one write, with the person's own write grant.
    match send(state, &grant, id, &held.write).await {
        Ok(ClaimWriteOutcome::Done(w)) => {
            tracing::info!(action = action.slug(), "claim action done");
            let (heading, new_claim_url) = match action {
                ClaimAction::Challenge => ("Challenge filed", None),
                ClaimAction::Label => ("Labels changed", None),
                ClaimAction::Supersede => (
                    "Claim superseded",
                    w.new_claim_id.map(|n| state.links.claim(n)),
                ),
            };
            result(
                heading,
                StatusCode::OK,
                Outcome::Done { new_claim_url },
                sent,
            )
        }
        Ok(ClaimWriteOutcome::Refused(f)) => {
            tracing::info!(action = action.slug(), status = f.status, code = ?f.code, "claim action refused upstream");
            let not_owner = f.code.as_deref() == Some("not_owner");
            let refused = Refused {
                status: f.status,
                code: f.code.map(|c| truncate_chars(&c, 100)),
                reason: f.reason,
                note: not_owner.then_some(NOT_OWNER),
                challenge_url: (not_owner && action != ClaimAction::Challenge)
                    .then(|| state.links.claim_action(id, ClaimAction::Challenge)),
            };
            result(
                "Not changed",
                StatusCode::from_u16(f.status).unwrap_or(StatusCode::BAD_REQUEST),
                Outcome::Refused(refused),
                sent,
            )
        }
        Ok(ClaimWriteOutcome::GrantRejected) => {
            drop_grant(state, &user).await;
            result(
                "Permission needed",
                StatusCode::FORBIDDEN,
                Outcome::Notice(GRANT_GONE.into()),
                sent,
            )
        }
        Err(e) => {
            tracing::warn!(action = action.slug(), error = %e, "claim action outcome unknown");
            result(
                "Outcome unknown",
                StatusCode::BAD_GATEWAY,
                Outcome::Notice(UNKNOWN.into()),
                sent,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claim(content: &str, truth: f64, labels: &[&str]) -> ClaimResponse {
        serde_json::from_value(serde_json::json!({
            "id": Uuid::nil(), "content": content, "truth_value": truth, "labels": labels
        }))
        .unwrap()
    }

    fn labels(add: &str, remove: &[&str], on: &[&str]) -> Result<ClaimWrite, String> {
        Input {
            add: add.into(),
            remove: remove.iter().map(|s| s.to_string()).collect(),
            ..Input::default()
        }
        .check(ClaimAction::Label, &claim("c", 0.5, on))
    }

    #[test]
    fn label_edits_are_trimmed_deduplicated_and_limited_to_changes() {
        assert_eq!(
            labels(" new \n\nnew\nold\n", &["gone"], &["old", "gone"]).unwrap(),
            ClaimWrite::Label {
                add: vec!["new".into()],
                remove: vec!["gone".into()]
            }
        );
        for (add, remove) in [
            ("", &[][..]),
            ("old", &[][..]),
            ("old", &["old"][..]),
            ("", &["never"][..]),
        ] {
            assert!(labels(add, remove, &["old"]).is_err(), "{add:?} {remove:?}");
        }
        let long = "x".repeat(MAX_LABEL_CHARS + 1);
        assert!(labels(&long, &[], &[]).is_err());
        assert!(labels(&long[1..], &[], &[]).is_ok());
        let many: Vec<String> = (0..=MAX_LABELS).map(|i| format!("l{i}")).collect();
        assert!(labels(&many.join("\n"), &[], &[]).is_err());
        assert!(labels(&many[1..].join("\n"), &[], &[]).is_ok());
    }

    #[test]
    fn a_supersession_needs_a_change_a_reason_and_a_truth_value_in_range() {
        let at = claim("same\r\ntext", 0.7, &[]);
        let input = |content: &str, truth: &str, reason: &str| Input {
            content: content.into(),
            truth_value: truth.into(),
            reason: reason.into(),
            ..Input::default()
        };
        let check = |i: Input| i.check(ClaimAction::Supersede, &at);
        assert!(check(input("same\ntext", "0.7", "r")).is_err(), "unchanged");
        assert!(check(input("same\ntext", "0.6", "r")).is_ok());
        assert!(check(input("new", "0.7", "r")).is_ok());
        assert!(check(input("new", "0.7", " \n")).is_err());
        assert!(check(input(" ", "0.7", "r")).is_err());
        for t in ["", "1.01", "-0.1", "NaN", "inf", "high"] {
            assert!(check(input("new", t, "r")).is_err(), "{t}");
        }
        assert!(check(input(&"x".repeat(MAX_CONTENT_BYTES + 1), "0.7", "r")).is_err());
        assert!(check(input(&"x".repeat(MAX_CONTENT_BYTES), "0.7", "r")).is_ok());
    }

    #[test]
    fn an_edit_gets_back_what_was_previewed() {
        for write in [
            ClaimWrite::Challenge {
                challenge_type: "factual_error".into(),
                explanation: "e\nf".into(),
            },
            ClaimWrite::Label {
                add: vec!["a".into(), "b".into()],
                remove: vec!["old".into()],
            },
            ClaimWrite::Supersede {
                content: "new".into(),
                truth_value: 0.1,
                reason: "r".into(),
            },
        ] {
            let again =
                Input::from_write(write.clone()).check(write.action(), &claim("c", 0.5, &["old"]));
            assert_eq!(again.unwrap(), write);
        }
    }

    #[test]
    fn pending_writes_are_bounded_and_single_use() {
        let p = PendingWrites::new();
        let session = SessionId::generate();
        // A new person every time: only the bound on everyone together acts.
        let hold = || {
            p.hold(Pending {
                owner: Owner::Person(Uuid::new_v4()),
                session: session.clone(),
                claim: Uuid::nil(),
                seen: Seen::of(&claim("c", 0.5, &[])),
                write: ClaimWrite::Label {
                    add: vec!["a".into()],
                    remove: vec![],
                },
            })
        };
        let first = hold();
        let take = |t: &str| p.take(t, &session, Uuid::nil(), ClaimAction::Label);
        for _ in 0..MAX_PENDING {
            hold();
        }
        assert_eq!(p.0.len(), MAX_PENDING);
        assert!(take(&first).is_none(), "the oldest was evicted");
        let last = hold();
        assert!(take(&last).is_some());
        assert!(take(&last).is_none());
    }
}
