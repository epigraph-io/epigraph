//! `/rulings`: the Rulings Docket, read-only (backlog f717ae8c, read views).
//!
//! - `/rulings?status=open|ruled|moot|resolved|all&label=&after=` lists docket items
//!   (the API decides which claims are items: see `epigraph-api`
//!   `routes/rulings_docket.rs`; this page never filters them itself) in
//!   one tab, newest page first, keyset-paged like `/recalls`;
//! - `/rulings/item/{id}` shows one item's dossier (question, background,
//!   stakes, options with consequence / effort / follow-up, recommendation,
//!   and the evidence context, each entry linked to its claim page when it
//!   cites one), its current ruling, every ruling, and every older dossier;
//!   a list row shows the recommended option;
//! - `/rulings/clusters?status=` groups the `graph_conflict` items by their
//!   dossier's cluster.
//!
//! Everything comes from the docket read API (`crate::upstream::rulings`),
//! which answers for the viewer: a viewer outside the team that owns the
//! dossiers and rulings sees the items with none of them. An API that does
//! not serve the docket yet (a 404) degrades each page to a notice that says
//! so.
//!
//! Recording a ruling (operator ruling 2026-12-07, STEP-UP only):
//!
//! - `GET /rulings/item/{id}/rule` is the item page's "Rule". Browsing
//!   sessions are read-only (`claims:read groups:read`); a session without a
//!   live write grant is sent to `GET /auth/step-up`, which asks the viewer
//!   to grant `claims:write` for this session and comes back here. With the
//!   grant, the form lists the dossier's options (a radio per option key,
//!   plus `moot`) and a note, and carries the grant's CSRF token.
//! - `POST /rulings/item/{id}/rule` checks, in order: same Origin, a real
//!   session (not the dev bearer), the configured team, a live write grant,
//!   the CSRF token (constant time), the form, and that the choice is one of
//!   the item's current options; then POSTs the ruling route with the
//!   grant's own bearer ([`crate::upstream::ruling_write`], the Explorer's
//!   only write) and shows the recorded ruling or the API's coded refusal.
//! - Both send `frame-ancestors 'none'`.
//!
//! With `EPIGRAPH_EXPLORER_RULINGS_GROUP_ID` unset there is no Rule button
//! and both routes refuse.

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use uuid::Uuid;

use crate::auth::{require_same_origin, PageCtx, SignedIn, WriteGrant};
use crate::error::AppError;
use crate::links::Links;
use crate::pages::entities::present::{fmt_time, query_param, short_id};
use crate::state::AppState;
use crate::upstream::ruling_write::{record_ruling, RecordRuling, RulingOutcome};
use crate::upstream::rulings::{
    sane_cursor, ClustersResponse, DocketItem, DocketItemDetail, DocketLabel, DocketPage,
    DocketStatus, Dossier, Ruling,
};
use crate::upstream::{degrade, truncate_chars, Degraded, UpstreamError};
use crate::view::render;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/rulings", get(docket))
        .route("/rulings/item/{id}", get(item))
        .route("/rulings/item/{id}/rule", get(rule_form).post(rule_submit))
        .route("/rulings/clusters", get(clusters))
}

/// Docket items per page.
pub const ITEMS_PER_PAGE: u32 = 25;
/// Longest item text in a list row.
const ROW_TEXT_CHARS: usize = 300;
/// Longest item text on the item page.
const ITEM_TEXT_CHARS: usize = 4_000;
/// Longest single dossier or ruling field (a ruling note is at most 20 000
/// bytes upstream).
const FIELD_CHARS: usize = 20_000;
/// Labels shown per item.
const LABELS_PER_ITEM: usize = 12;

/// A docket or clusters read on an API without the docket routes.
const NO_DOCKET_API: &str = "This EpiGraph API does not serve the rulings docket yet.";
/// An item read that 404s. One sentence for every cause, so the page does
/// not tell a viewer whether an item they cannot read exists.
const NO_ITEM: &str = "Nothing to show: this is not a docket item you can read, \
                       or this EpiGraph API does not serve the rulings docket yet.";

/// Like [`degrade`], with `not_found` as the notice for an upstream 404.
fn degrade_404<T>(
    result: Result<T, UpstreamError>,
    not_found: &'static str,
) -> Result<Degraded<T>, AppError> {
    match result {
        Err(UpstreamError::NotFound { .. }) => {
            tracing::debug!("rulings docket read answered 404");
            Ok(Degraded::unavailable(not_found))
        }
        other => degrade(other),
    }
}

// ---- shared view pieces ----------------------------------------------------------

struct Tab {
    title: &'static str,
    url: String,
    current: bool,
}

struct StatusView {
    word: &'static str,
    /// `open`, `ruled`, `moot`, `resolved` or `unknown`: the badge's modifier
    /// class.
    class: &'static str,
}

fn status_view(raw: &str) -> StatusView {
    match raw.trim() {
        "open" => StatusView {
            word: "Open",
            class: "open",
        },
        "ruled" => StatusView {
            word: "Ruled",
            class: "ruled",
        },
        "moot" => StatusView {
            word: "Moot",
            class: "moot",
        },
        "resolved" => StatusView {
            word: "Resolved",
            class: "resolved",
        },
        _ => StatusView {
            word: "Unknown",
            class: "unknown",
        },
    }
}

fn labels_view(labels: &[String]) -> Vec<String> {
    labels
        .iter()
        .take(LABELS_PER_ITEM)
        .map(|l| truncate_chars(l, 60))
        .collect()
}

fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// One item in a list (docket tab or cluster).
struct ItemRow {
    url: String,
    content: String,
    status: StatusView,
    labels: Vec<String>,
    question: Option<String>,
    /// The dossier's recommended option (its label, else its key).
    recommended: Option<String>,
    choice: Option<String>,
    ruled: String,
    ruling_count: u64,
    created: String,
}

fn item_row(it: &DocketItem, links: &Links) -> ItemRow {
    ItemRow {
        url: links.rulings_item(it.item_id),
        content: truncate_chars(it.content.trim(), ROW_TEXT_CHARS),
        status: status_view(&it.status),
        labels: labels_view(&it.labels),
        question: it
            .dossier
            .as_ref()
            .map(|d| truncate_chars(d.question.trim(), ROW_TEXT_CHARS))
            .filter(|q| !q.is_empty()),
        recommended: it.dossier.as_ref().and_then(recommended_label),
        choice: it
            .current_ruling
            .as_ref()
            .map(|r| truncate_chars(&r.choice, 200)),
        ruled: it
            .current_ruling
            .as_ref()
            .map(|r| fmt_time(r.ruled_at.as_deref().or(r.created_at.as_deref())))
            .unwrap_or_default(),
        ruling_count: it.ruling_count,
        created: fmt_time(it.created_at.as_deref()),
    }
}

// ---- /rulings ------------------------------------------------------------------------

#[derive(Template)]
#[template(path = "rulings/docket.html")]
struct DocketTemplate {
    ctx: PageCtx,
    ruling_enabled: bool,
    tabs: Vec<Tab>,
    labels: Vec<Tab>,
    clusters_url: String,
    empty_text: &'static str,
    docket: Degraded<DocketView>,
}

struct DocketView {
    rows: Vec<ItemRow>,
    /// True on a page reached through `?after=`.
    paged: bool,
    newest_url: String,
    older_url: Option<String>,
}

fn docket_tabs(status: DocketStatus, label: Option<DocketLabel>, links: &Links) -> Vec<Tab> {
    let label = label.map(DocketLabel::as_str);
    DocketStatus::TABS
        .into_iter()
        .map(|s| Tab {
            title: s.title(),
            url: links.rulings(s.as_str(), label, None),
            current: s == status,
        })
        .collect()
}

fn label_tabs(status: DocketStatus, label: Option<DocketLabel>, links: &Links) -> Vec<Tab> {
    let mut tabs = vec![Tab {
        title: "Any docket label",
        url: links.rulings(status.as_str(), None, None),
        current: label.is_none(),
    }];
    tabs.extend(DocketLabel::ALL.into_iter().map(|l| Tab {
        title: l.as_str(),
        url: links.rulings(status.as_str(), Some(l.as_str()), None),
        current: label == Some(l),
    }));
    tabs
}

fn empty_text(status: DocketStatus) -> &'static str {
    match status {
        DocketStatus::Open => "No open items on the docket.",
        DocketStatus::Ruled => "No ruled items on the docket.",
        DocketStatus::Moot => "No moot items on the docket.",
        DocketStatus::Resolved => "No resolved items on the docket.",
        DocketStatus::All => "No items on the docket.",
    }
}

fn docket_view(
    page: &DocketPage,
    status: DocketStatus,
    label: Option<DocketLabel>,
    paged: bool,
    links: &Links,
) -> DocketView {
    let label = label.map(DocketLabel::as_str);
    DocketView {
        rows: page.items.iter().map(|it| item_row(it, links)).collect(),
        paged,
        newest_url: links.rulings(status.as_str(), label, None),
        older_url: page
            .next_cursor
            .as_deref()
            .and_then(|c| sane_cursor(Some(c)))
            .map(|c| links.rulings(status.as_str(), label, Some(c))),
    }
}

async fn docket(
    State(state): State<AppState>,
    user: SignedIn,
    RawQuery(query): RawQuery,
) -> Result<Html<String>, AppError> {
    let q = query.as_deref();
    let status = query_param(q, "status")
        .as_deref()
        .and_then(DocketStatus::parse)
        .unwrap_or(DocketStatus::Open);
    let label = query_param(q, "label")
        .as_deref()
        .and_then(DocketLabel::parse);
    let after = query_param(q, "after");
    let after = sane_cursor(after.as_deref());
    let api = user.api(&state);
    let links = &state.links;
    let docket = degrade_404(
        api.rulings_docket(status, label, after, ITEMS_PER_PAGE)
            .await,
        NO_DOCKET_API,
    )?
    .map(|p| docket_view(&p, status, label, after.is_some(), links));
    render(&DocketTemplate {
        ruling_enabled: state.config.rulings_group_id.is_some(),
        tabs: docket_tabs(status, label, links),
        labels: label_tabs(status, label, links),
        clusters_url: links.rulings_clusters(DocketStatus::All.as_str()),
        empty_text: empty_text(status),
        docket,
        ctx: user.ctx,
    })
}

// ---- /rulings/item/{id} ----------------------------------------------------------

#[derive(Template)]
#[template(path = "rulings/item.html")]
struct ItemTemplate {
    ctx: PageCtx,
    ruling_enabled: bool,
    /// The "Rule" link, when rulings can be recorded here.
    rule_url: Option<String>,
    short: String,
    docket_url: String,
    detail: Degraded<ItemView>,
}

struct ItemView {
    content: String,
    claim_url: String,
    status: StatusView,
    labels: Vec<String>,
    author: Option<AgentLink>,
    created: String,
    dossier: Option<DossierView>,
    current: Option<RulingView>,
    rulings: Vec<RulingView>,
    rulings_text: String,
    history: Vec<DossierHistoryRow>,
}

struct AgentLink {
    url: String,
    short: String,
}

fn agent_link(id: Option<Uuid>, links: &Links) -> Option<AgentLink> {
    id.map(|a| AgentLink {
        url: links.agent(a),
        short: short_id(a),
    })
}

struct DossierView {
    claim_url: Option<String>,
    question: String,
    background: String,
    stakes: Option<String>,
    context: Vec<ContextView>,
    options: Vec<OptionView>,
    recommendation: Option<RecommendationView>,
    cluster: Option<String>,
    clusters_url: String,
}

/// One evidence entry. `claim_url` is set only from a parsed claim id: the
/// free-text `ref` is never put in a link.
struct ContextView {
    kind: String,
    title: String,
    reference: String,
    claim_url: Option<String>,
    excerpt: String,
    why: String,
}

struct OptionView {
    key: String,
    label: String,
    consequence: String,
    effort: String,
    follow_up: String,
    recommended: bool,
}

struct RecommendationView {
    /// The recommended option's label, or its key when no option has it.
    option: String,
    rationale: String,
}

struct RulingView {
    claim_url: String,
    choice: String,
    note: String,
    when: String,
    author: Option<AgentLink>,
    current: bool,
}

struct DossierHistoryRow {
    claim_url: String,
    when: String,
    question: String,
    options: Vec<String>,
    recommended: Option<String>,
}

fn field(s: &str) -> String {
    truncate_chars(s.trim(), FIELD_CHARS)
}

fn recommended_label(d: &Dossier) -> Option<String> {
    let rec = d.recommendation.as_ref()?;
    let key = rec.option_key.trim();
    let label = d
        .options
        .iter()
        .find(|o| o.key == key)
        .map(|o| o.label.trim())
        .filter(|l| !l.is_empty())
        .unwrap_or(key);
    // A blank option_key (the HTTP write API does not check it against the
    // options) names no option: show no "Recommended:" line rather than an
    // empty one.
    if label.is_empty() {
        return None;
    }
    Some(truncate_chars(label, 200))
}

fn dossier_view(d: &Dossier, claim: Option<Uuid>, links: &Links) -> DossierView {
    let rec_key = d.recommendation.as_ref().map(|r| r.option_key.trim());
    DossierView {
        claim_url: claim.map(|c| links.claim(c)),
        question: field(&d.question),
        background: field(&d.background),
        stakes: d.stakes.as_deref().map(field).filter(|s| !s.is_empty()),
        context: d
            .context
            .iter()
            .map(|c| ContextView {
                kind: truncate_chars(c.kind.trim(), 40),
                title: truncate_chars(c.title.trim(), 500),
                reference: truncate_chars(c.reference.trim(), 500),
                claim_url: c
                    .claim_id
                    .as_deref()
                    .and_then(|id| Uuid::parse_str(id.trim()).ok())
                    .map(|id| links.claim(id)),
                excerpt: field(&c.excerpt),
                why: field(&c.why),
            })
            .collect(),
        options: d
            .options
            .iter()
            .map(|o| OptionView {
                key: truncate_chars(&o.key, 100),
                label: field(&o.label),
                consequence: field(&o.consequence),
                effort: field(&o.effort),
                follow_up: field(&o.follow_up),
                recommended: rec_key == Some(o.key.as_str()),
            })
            .collect(),
        recommendation: d.recommendation.as_ref().map(|r| RecommendationView {
            option: recommended_label(d).unwrap_or_default(),
            rationale: field(&r.rationale),
        }),
        cluster: d
            .cluster
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .map(|c| truncate_chars(c, 200)),
        clusters_url: links.rulings_clusters(DocketStatus::All.as_str()),
    }
}

fn ruling_view(r: &Ruling, links: &Links) -> RulingView {
    RulingView {
        claim_url: links.claim(r.claim_id),
        choice: truncate_chars(r.choice.trim(), 200),
        note: field(&r.note),
        when: fmt_time(r.ruled_at.as_deref().or(r.created_at.as_deref())),
        author: agent_link(r.author_agent_id, links),
        current: r.is_current,
    }
}

/// THE dossier of an item, with its claim: the item's newest, else the
/// newest version listed when the item does not carry it inline.
fn current_dossier(detail: &DocketItemDetail) -> (Option<Uuid>, Option<&Dossier>) {
    let it = &detail.item;
    match (&it.dossier, detail.dossiers.first()) {
        (Some(d), _) => (it.dossier_claim_id, Some(d)),
        (None, Some(v)) => (Some(v.claim_id), Some(&v.dossier)),
        (None, None) => (None, None),
    }
}

fn item_view(detail: &DocketItemDetail, links: &Links) -> ItemView {
    let it = &detail.item;
    let (dossier_claim, dossier) = current_dossier(detail);
    let current = it
        .current_ruling
        .as_ref()
        .or_else(|| detail.rulings.iter().find(|r| r.is_current))
        .map(|r| RulingView {
            current: true,
            ..ruling_view(r, links)
        });
    ItemView {
        content: truncate_chars(it.content.trim(), ITEM_TEXT_CHARS),
        claim_url: links.claim(it.item_id),
        status: status_view(&it.status),
        labels: labels_view(&it.labels),
        author: agent_link(it.agent_id, links),
        created: fmt_time(it.created_at.as_deref()),
        dossier: dossier.map(|d| dossier_view(d, dossier_claim, links)),
        current,
        rulings_text: plural(detail.rulings.len(), "ruling", "rulings"),
        rulings: detail
            .rulings
            .iter()
            .map(|r| ruling_view(r, links))
            .collect(),
        history: detail
            .dossiers
            .iter()
            .filter(|v| Some(v.claim_id) != dossier_claim)
            .map(|v| DossierHistoryRow {
                claim_url: links.claim(v.claim_id),
                when: fmt_time(v.created_at.as_deref()),
                question: field(&v.dossier.question),
                options: v
                    .dossier
                    .options
                    .iter()
                    .map(|o| truncate_chars(o.label.trim(), 200))
                    .collect(),
                recommended: recommended_label(&v.dossier),
            })
            .collect(),
    }
}

async fn item(
    State(state): State<AppState>,
    user: SignedIn,
    Path(raw): Path<String>,
) -> Result<Html<String>, AppError> {
    let id = Uuid::parse_str(raw.trim()).map_err(|_| AppError::NotFound("docket item".into()))?;
    let api = user.api(&state);
    let links = &state.links;
    let detail =
        degrade_404(api.rulings_docket_item(id).await, NO_ITEM)?.map(|d| item_view(&d, links));
    let ruling_enabled = state.config.rulings_group_id.is_some();
    render(&ItemTemplate {
        ruling_enabled,
        rule_url: ruling_enabled.then(|| links.rulings_rule(id)),
        short: short_id(id),
        docket_url: links.rulings_home(),
        detail,
        ctx: user.ctx,
    })
}

// ---- /rulings/item/{id}/rule -----------------------------------------------------

/// The choice that makes an item moot (the API's `MOOT_CHOICE`), offered
/// beside the dossier's options.
const MOOT_CHOICE: &str = "moot";
/// The ruling route's note ceiling, in bytes.
pub const MAX_NOTE_BYTES: usize = 20_000;
/// The ruling route's choice ceiling, in characters.
const MAX_CHOICE_CHARS: usize = 200;

const NOT_CONFIGURED: &str = "Recording a ruling from the Explorer is not enabled on this server.";
const NEEDS_SESSION: &str =
    "Recording a ruling needs a signed-in session: sign in through the Explorer.";
const GRANT_GONE: &str = "Your permission to record rulings has expired or was withdrawn. \
                          Nothing was recorded. Press Rule again to grant it for this session.";
const BAD_CSRF: &str = "This form has expired or did not come from this page. Nothing was \
                        recorded. Open the ruling form again.";

/// `frame-ancestors 'none'`, for the form and its result.
fn unframeable(html: Html<String>, status: StatusCode) -> Response {
    let mut resp = (status, html).into_response();
    if let Ok(v) = crate::security::content_security_policy("'none'") {
        resp.headers_mut()
            .insert(header::CONTENT_SECURITY_POLICY, v);
    }
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// The configured team, or the refusal every ruling route gives without it.
fn ruling_team(state: &AppState) -> Result<Uuid, AppError> {
    state
        .config
        .rulings_group_id
        .ok_or_else(|| AppError::Forbidden(NOT_CONFIGURED.into()))
}

/// The viewer's live write grant, if any. The dev bearer has no session and
/// so can never hold one.
fn live_grant(state: &AppState, user: &SignedIn) -> Result<Option<WriteGrant>, AppError> {
    let id = user
        .auth
        .session_id()
        .ok_or_else(|| AppError::Forbidden(NEEDS_SESSION.into()))?;
    let session = state.sessions.get(id).ok_or(AppError::Unauthorized)?;
    Ok(session.live_write_grant().cloned())
}

struct ChoiceView {
    key: String,
    label: String,
    recommended: bool,
}

/// The choices a ruling on this item may take: the current dossier's option
/// keys, then `moot`.
fn choices(detail: &DocketItemDetail) -> Vec<ChoiceView> {
    let (_, dossier) = current_dossier(detail);
    let rec = dossier
        .and_then(|d| d.recommendation.as_ref())
        .map(|r| r.option_key.trim());
    let mut out: Vec<ChoiceView> = dossier
        .map(|d| d.options.as_slice())
        .unwrap_or_default()
        .iter()
        .filter(|o| {
            let k = o.key.trim();
            !k.is_empty() && k == o.key && k.chars().count() <= MAX_CHOICE_CHARS
        })
        .map(|o| ChoiceView {
            key: o.key.clone(),
            label: field(if o.label.trim().is_empty() {
                &o.key
            } else {
                &o.label
            }),
            recommended: rec == Some(o.key.as_str()),
        })
        .collect();
    if !out.iter().any(|c| c.key == MOOT_CHOICE) {
        out.push(ChoiceView {
            key: MOOT_CHOICE.into(),
            label: "Moot: the question no longer needs a decision".into(),
            recommended: false,
        });
    }
    out
}

#[derive(Template)]
#[template(path = "rulings/rule.html")]
struct RuleTemplate {
    ctx: PageCtx,
    short: String,
    item_url: String,
    content: String,
    question: Option<String>,
    options: Vec<ChoiceView>,
    action: String,
    csrf_token: String,
    grant_until: String,
    note_max: usize,
}

async fn rule_form(
    State(state): State<AppState>,
    user: SignedIn,
    Path(raw): Path<String>,
) -> Result<Response, AppError> {
    let id = Uuid::parse_str(raw.trim()).map_err(|_| AppError::NotFound("docket item".into()))?;
    ruling_team(&state)?;
    let links = &state.links;
    let Some(grant) = live_grant(&state, &user)? else {
        // "Rule" asks for claims:write, for this session, and comes back.
        let to = links.step_up(&links.rulings_rule(id));
        let mut resp = StatusCode::SEE_OTHER.into_response();
        let loc = HeaderValue::from_str(&to)
            .map_err(|_| AppError::Internal("step-up URL is not a header value".into()))?;
        resp.headers_mut().insert(header::LOCATION, loc);
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return Ok(resp);
    };
    let detail = match user.api(&state).rulings_docket_item(id).await {
        Err(UpstreamError::NotFound { .. }) => {
            return Err(AppError::NotFound("docket item".into()))
        }
        other => other?,
    };
    let (_, dossier) = current_dossier(&detail);
    let page = RuleTemplate {
        short: short_id(id),
        item_url: links.rulings_item(id),
        content: truncate_chars(detail.item.content.trim(), ITEM_TEXT_CHARS),
        question: dossier
            .map(|d| field(&d.question))
            .filter(|q| !q.is_empty()),
        options: choices(&detail),
        action: links.rulings_rule(id),
        csrf_token: grant.csrf_token().to_string(),
        grant_until: fmt_time(Some(&grant.expires_at().to_rfc3339())),
        note_max: MAX_NOTE_BYTES,
        ctx: user.ctx,
    };
    Ok(unframeable(render(&page)?, StatusCode::OK))
}

enum RuledResult {
    Recorded {
        choice: String,
        note: String,
        ruled: String,
        claim_url: String,
        was_created: bool,
    },
    Refused {
        status: u16,
        code: Option<String>,
        field: Option<String>,
        reason: String,
    },
    Notice {
        message: &'static str,
    },
}

#[derive(Template)]
#[template(path = "rulings/ruled.html")]
struct RuledTemplate {
    ctx: PageCtx,
    short: String,
    title: &'static str,
    item_url: String,
    again_url: Option<String>,
    result: RuledResult,
}

/// The submitted form: `csrf_token`, `choice`, `note`. A repeated field
/// counts as malformed.
struct RuleForm {
    csrf_token: Option<String>,
    choice: Option<String>,
    note: Option<String>,
}

fn parse_rule_form(body: &[u8]) -> Result<RuleForm, AppError> {
    let mut f = RuleForm {
        csrf_token: None,
        choice: None,
        note: None,
    };
    for (k, v) in url::form_urlencoded::parse(body) {
        let slot = match k.as_ref() {
            "csrf_token" => &mut f.csrf_token,
            "choice" => &mut f.choice,
            "note" => &mut f.note,
            _ => continue,
        };
        if slot.replace(v.into_owned()).is_some() {
            return Err(AppError::BadRequest(
                "The ruling form was sent with a repeated field.".into(),
            ));
        }
    }
    Ok(f)
}

async fn rule_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    user: SignedIn,
    Path(raw): Path<String>,
    body: Bytes,
) -> Result<Response, AppError> {
    // 1. Our own page posted this.
    require_same_origin(&state, &headers)?;
    let id = Uuid::parse_str(raw.trim()).map_err(|_| AppError::NotFound("docket item".into()))?;
    // 2. The team the ruling goes to.
    let team = ruling_team(&state)?;
    let links = &state.links;
    let page = |title, status, again: bool, result| -> Result<Response, AppError> {
        let html = render(&RuledTemplate {
            ctx: user.ctx.clone(),
            short: short_id(id),
            title,
            item_url: links.rulings_item(id),
            again_url: again.then(|| links.rulings_rule(id)),
            result,
        })?;
        Ok(unframeable(html, status))
    };
    // 3. A real session holding a live write grant (step-up done).
    let Some(grant) = live_grant(&state, &user)? else {
        return page(
            "Permission needed",
            StatusCode::FORBIDDEN,
            true,
            RuledResult::Notice {
                message: GRANT_GONE,
            },
        );
    };
    // 4. The CSRF token minted with that grant.
    let form = parse_rule_form(&body)?;
    if !grant.csrf_matches(form.csrf_token.as_deref()) {
        tracing::warn!("ruling POST refused: CSRF token missing or wrong");
        return Err(AppError::Forbidden(BAD_CSRF.into()));
    }
    // 5. The form itself.
    let choice = form.choice.unwrap_or_default();
    let note = form.note.unwrap_or_default();
    if choice.is_empty() {
        return Err(AppError::BadRequest("Choose an option.".into()));
    }
    if note.len() > MAX_NOTE_BYTES {
        return Err(AppError::BadRequest(format!(
            "The note is longer than {MAX_NOTE_BYTES} bytes."
        )));
    }
    // 6. One of this item's current choices (read with the READ token).
    let detail = match user.api(&state).rulings_docket_item(id).await {
        Err(UpstreamError::NotFound { .. }) => {
            return Err(AppError::NotFound("docket item".into()))
        }
        other => other?,
    };
    if !choices(&detail).iter().any(|c| c.key == choice) {
        return Err(AppError::BadRequest(
            "That is not one of this item's options; its dossier may have changed. \
             Open the ruling form again."
                .into(),
        ));
    }
    // 7. The one write, with the viewer's own write grant.
    let body = RecordRuling {
        group_id: team,
        choice,
        note,
    };
    match record_ruling(&state, &grant, id, &body).await? {
        RulingOutcome::Recorded(r) => {
            tracing::info!(was_created = r.was_created, "ruling recorded");
            let ruling = &r.ruling;
            page(
                if r.was_created {
                    "Ruling recorded"
                } else {
                    "Ruling already recorded"
                },
                StatusCode::OK,
                false,
                RuledResult::Recorded {
                    choice: truncate_chars(ruling.choice.trim(), MAX_CHOICE_CHARS),
                    note: field(&ruling.note),
                    ruled: fmt_time(ruling.ruled_at.as_deref().or(ruling.created_at.as_deref())),
                    claim_url: links.claim(ruling.claim_id),
                    was_created: r.was_created,
                },
            )
        }
        RulingOutcome::Refused(f) => {
            tracing::info!(status = f.status, code = ?f.code, "ruling refused upstream");
            let status = StatusCode::from_u16(f.status).unwrap_or(StatusCode::BAD_REQUEST);
            page(
                "Ruling not recorded",
                status,
                true,
                RuledResult::Refused {
                    status: f.status,
                    code: f.code.map(|c| truncate_chars(&c, 100)),
                    field: f.field,
                    reason: f.reason,
                },
            )
        }
        RulingOutcome::GrantRejected => {
            // The write grant is dead upstream; the read session is not.
            if let Some(sid) = user.auth.session_id() {
                if let Some(g) = state.sessions.take_write_grant(sid) {
                    crate::auth::oauth::revoke_write_grant_quietly(&state, &g).await;
                }
            }
            page(
                "Permission needed",
                StatusCode::FORBIDDEN,
                true,
                RuledResult::Notice {
                    message: GRANT_GONE,
                },
            )
        }
    }
}

// ---- /rulings/clusters -----------------------------------------------------------

#[derive(Template)]
#[template(path = "rulings/clusters.html")]
struct ClustersTemplate {
    ctx: PageCtx,
    tabs: Vec<Tab>,
    docket_url: String,
    clusters: Degraded<Vec<ClusterView>>,
}

struct ClusterView {
    title: String,
    /// A singleton keyed by its own item id (no dossier or no cluster).
    singleton: bool,
    count_text: String,
    rows: Vec<ItemRow>,
}

fn clusters_view(resp: &ClustersResponse, links: &Links) -> Vec<ClusterView> {
    resp.clusters
        .iter()
        .map(|c| {
            let singleton = match c.items.as_slice() {
                [only] => Uuid::parse_str(c.cluster.trim()).ok() == Some(only.item_id),
                _ => false,
            };
            ClusterView {
                title: truncate_chars(c.cluster.trim(), 200),
                singleton,
                count_text: plural(c.items.len(), "item", "items"),
                rows: c.items.iter().map(|it| item_row(it, links)).collect(),
            }
        })
        .collect()
}

async fn clusters(
    State(state): State<AppState>,
    user: SignedIn,
    RawQuery(query): RawQuery,
) -> Result<Html<String>, AppError> {
    let status = query_param(query.as_deref(), "status")
        .as_deref()
        .and_then(DocketStatus::parse)
        .unwrap_or(DocketStatus::All);
    let api = user.api(&state);
    let links = &state.links;
    let clusters = degrade_404(api.rulings_clusters(status).await, NO_DOCKET_API)?
        .map(|r| clusters_view(&r, links));
    render(&ClustersTemplate {
        tabs: DocketStatus::TABS
            .into_iter()
            .map(|s| Tab {
                title: s.title(),
                url: links.rulings_clusters(s.as_str()),
                current: s == status,
            })
            .collect(),
        docket_url: links.rulings_home(),
        clusters,
        ctx: user.ctx,
    })
}
