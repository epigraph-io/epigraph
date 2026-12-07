//! `/rulings`: the Rulings Docket, read-only (backlog f717ae8c, read views).
//!
//! - `/rulings?status=open|ruled|moot|all&label=&after=` lists docket items
//!   (current claims labelled `decision`, `decision-needed` or
//!   `graph_conflict`) in one tab, newest page first, keyset-paged like
//!   `/recalls`;
//! - `/rulings/item/{id}` shows one item's dossier (question, background,
//!   options with consequence / effort / follow-up, recommendation), its
//!   current ruling, every ruling, and every older dossier;
//! - `/rulings/clusters?status=` groups the `graph_conflict` items by their
//!   dossier's cluster.
//!
//! Everything comes from the docket read API (`crate::upstream::rulings`),
//! which answers for the viewer: a viewer outside the team that owns the
//! dossiers and rulings sees the items with none of them. An API that does
//! not serve the docket yet (a 404) degrades each page to a notice that says
//! so. Recording a ruling is not offered here: Explorer sessions are
//! read-only (`claims:read groups:read`), so the ruling form waits for a
//! write-scoped session and is named on every page as not available yet.

use askama::Template;
use axum::extract::{Path, RawQuery, State};
use axum::response::Html;
use axum::routing::get;
use axum::Router;
use uuid::Uuid;

use crate::auth::{PageCtx, SignedIn};
use crate::error::AppError;
use crate::links::Links;
use crate::pages::entities::present::{fmt_time, query_param, short_id};
use crate::state::AppState;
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
    /// `open`, `ruled`, `moot` or `unknown`: the badge's modifier class.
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
    options: Vec<OptionView>,
    recommendation: Option<RecommendationView>,
    cluster: Option<String>,
    clusters_url: String,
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
    Some(truncate_chars(label, 200))
}

fn dossier_view(d: &Dossier, claim: Option<Uuid>, links: &Links) -> DossierView {
    let rec_key = d.recommendation.as_ref().map(|r| r.option_key.trim());
    DossierView {
        claim_url: claim.map(|c| links.claim(c)),
        question: field(&d.question),
        background: field(&d.background),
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

fn item_view(detail: &DocketItemDetail, links: &Links) -> ItemView {
    let it = &detail.item;
    // THE dossier is the item's newest; fall back to the newest version
    // listed when the item does not carry it inline.
    let (dossier_claim, dossier) = match (&it.dossier, detail.dossiers.first()) {
        (Some(d), _) => (it.dossier_claim_id, Some(d)),
        (None, Some(v)) => (Some(v.claim_id), Some(&v.dossier)),
        (None, None) => (None, None),
    };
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
    render(&ItemTemplate {
        short: short_id(id),
        docket_url: links.rulings_home(),
        detail,
        ctx: user.ctx,
    })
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
