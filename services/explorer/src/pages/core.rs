//! `/`, `/search`, `/claim/:id` (plan §3.4). OWNED BY THE CORE AREA.
//!
//! The claim composition and the search runner live in submodules so
//! `/bff/claim/:id` and `/bff/search` (`crate::bff::core`) serve exactly
//! what the pages render.

pub mod claim_view;
pub mod relationships;
pub mod search_view;
pub mod vocab;

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use askama::Template;
use axum::extract::{Path, Query, State};
use axum::response::Html;
use axum::routing::get;
use axum::Router;
use uuid::Uuid;

use self::claim_view::{
    compose, og_for_claim, og_generic, ClaimView, EdgeEvidenceRow, Og, RawLensQuery,
};
use self::search_view::{Mode, RawSearchQuery, SearchOutcome, SearchParams};
use self::vocab::{fmt_count, fmt_datetime, fmt_prob};
use crate::auth::{Caller, PageCtx, SignedIn};
use crate::error::AppError;
use crate::state::AppState;
use crate::upstream::claim_write::ClaimAction;
use crate::upstream::core::{CommunitiesOverview, ThemesOverview};
use crate::upstream::{degrade, Degraded, StatsResponse, UpstreamError};
use crate::view::render;

/// Items shown per landing overview list.
pub const OVERVIEW_ITEMS: usize = 12;
/// How long landing data is cached per viewer (plan §3.4: 60 s overviews).
pub const LANDING_CACHE_TTL: Duration = Duration::from_secs(60);
/// The longest the landing page waits for the communities overview, whatever
/// the upstream timeout.
pub const LANDING_COMMUNITIES_BUDGET_CAP: Duration = Duration::from_secs(2);

/// How long the landing page waits for the communities overview before it
/// renders without it: a third of the per-call upstream timeout, at most
/// [`LANDING_COMMUNITIES_BUDGET_CAP`]. Upstream aggregates every claim the
/// viewer can read, so for a viewer who reads most of the graph it takes
/// seconds however few supernodes are asked for.
pub fn landing_communities_budget(upstream_timeout: Duration) -> Duration {
    (upstream_timeout / 3).min(LANDING_COMMUNITIES_BUDGET_CAP)
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/", get(landing))
        .route("/search", get(search))
        .route("/claim/{id}", get(claim))
}

/// A malformed claim id is a missing claim: 404, and no upstream call.
pub fn parse_claim_id(raw: &str) -> Result<Uuid, AppError> {
    Uuid::parse_str(raw.trim()).map_err(|_| AppError::NotFound("claim".into()))
}

// ---- / -------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct StatRow {
    pub label: &'static str,
    pub value: String,
}

/// `GET /api/v1/stats` is per-viewer: every count is of rows this viewer
/// may read, not of rows that exist. Two signed-in readers get different
/// numbers, and the page must not present them as the corpus size.
#[derive(Debug, Clone)]
pub struct StatsView {
    pub rows: Vec<StatRow>,
    pub computed: Option<String>,
}

#[derive(Debug, Clone)]
pub struct OverviewItem {
    pub href: String,
    pub label: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct OverviewList {
    pub items: Vec<OverviewItem>,
    /// Entries the viewer can read (only the first [`OVERVIEW_ITEMS`] show).
    pub total: usize,
    /// Run status worth telling the reader ("no clustering yet", …).
    pub note: Option<String>,
}

#[derive(Template)]
#[template(path = "core/landing.html")]
struct LandingPage {
    ctx: PageCtx,
    stats: Degraded<StatsView>,
    themes: Degraded<OverviewList>,
    communities: Degraded<OverviewList>,
    modes: [Mode; 3],
}

async fn landing(State(state): State<AppState>, user: SignedIn) -> Result<Html<String>, AppError> {
    let api = user.api(&state);
    // Read before the data it keys (see `SignedIn::cache_scope`).
    // A failure each section's data call would share degrades every section
    // with it, without making those calls (`cached`).
    let scope = user.cache_scope(&api).await;
    let key = |what: &str| {
        scope
            .clone()
            .map(|s| s.map(|who| format!("core:landing:{what}:{who}")))
    };
    // Dropping this call at the deadline cannot cut a token refresh short: the
    // `cache_scope` read above already renewed a stale token or failed, and on
    // a failure no call below is made.
    let communities = async {
        let budget = landing_communities_budget(state.upstream.timeout());
        tokio::time::timeout(budget, api.landing_communities(budget))
            .await
            .unwrap_or(Err(UpstreamError::Timeout))
    };
    let (stats, themes, communities) = tokio::join!(
        cached(&state, key("stats"), api.stats()),
        cached(&state, key("themes"), api.landing_themes()),
        cached(&state, key("communities"), communities),
    );
    let links = &state.links;
    render(&LandingPage {
        ctx: user.ctx,
        stats: degrade(stats)?.map(|s| stats_view(&s)),
        themes: degrade(themes)?.map(|t| themes_list(&t, links)),
        communities: degrade(communities)?.map(|c| communities_list(&c, links)),
        modes: Mode::ALL,
    })
}

/// Per-viewer TTL cache in front of an upstream call. Only successes are
/// cached; the key must carry `SignedIn::cache_scope` (upstream visibility
/// differs per viewer, so two viewers get different result sets from the
/// same URL, and changes with the viewer's group memberships). An `Ok(None)`
/// key bypasses the cache; an `Err` key is returned as is. `call` is not
/// polled on a hit or an `Err` key.
async fn cached<T, F>(
    state: &AppState,
    key: Result<Option<String>, UpstreamError>,
    call: F,
) -> Result<Arc<T>, UpstreamError>
where
    T: Send + Sync + 'static,
    F: Future<Output = Result<T, UpstreamError>>,
{
    let key = key?;
    if let Some(hit) = key.as_ref().and_then(|k| state.cache.get::<T>(k)) {
        return Ok(hit);
    }
    let value = Arc::new(call.await?);
    if let Some(k) = key {
        state.cache.insert(k, Arc::clone(&value), LANDING_CACHE_TTL);
    }
    Ok(value)
}

fn stats_view(s: &StatsResponse) -> StatsView {
    let row = |label, n| StatRow {
        label,
        value: fmt_count(n),
    };
    StatsView {
        rows: vec![
            row("Claims", s.claims),
            row("Edges", s.edges),
            row("Evidence", s.evidence),
            row("Embeddings", s.embeddings),
            row("Agents", s.agents),
            row("Frames", s.frames),
            row("Workflows", s.workflows),
        ],
        computed: s.computed_at.as_ref().map(fmt_datetime),
    }
}

fn themes_list(t: &ThemesOverview, links: &crate::links::Links) -> OverviewList {
    // Upstream already orders by claim_count DESC, id ASC. One page (200) is
    // enough for OVERVIEW_ITEMS; `total` is upstream's, over all pages.
    OverviewList {
        items: t
            .themes
            .iter()
            .take(OVERVIEW_ITEMS)
            .map(|th| OverviewItem {
                href: links.theme(th.id),
                label: nonempty_label(&th.label, "Untitled theme"),
                detail: format!("{} claims", fmt_count(th.claim_count)),
            })
            .collect(),
        total: t
            .total
            .map_or(t.themes.len(), |n| usize::try_from(n).unwrap_or(usize::MAX)),
        note: None,
    }
}

fn communities_list(c: &CommunitiesOverview, links: &crate::links::Links) -> OverviewList {
    let mut nodes: Vec<_> = c.supernodes.iter().collect();
    nodes.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.label.cmp(&b.label)));
    let note = if c.status.as_deref() == Some("no_clusters_computed") {
        Some("No clustering run has been computed yet.".to_string())
    } else if c.degraded {
        Some("The latest clustering run is marked degraded.".to_string())
    } else {
        None
    };
    OverviewList {
        items: nodes
            .into_iter()
            .take(OVERVIEW_ITEMS)
            .map(|n| {
                let mut detail = format!("{} claims", fmt_count(n.size));
                if n.mean_betp.is_some() {
                    detail.push_str(&format!(" · mean BetP {}", fmt_prob(n.mean_betp)));
                }
                OverviewItem {
                    href: links.community(n.cluster_id),
                    label: nonempty_label(&n.label, "Unnamed community"),
                    detail,
                }
            })
            .collect(),
        total: c
            .total_supernodes
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(c.supernodes.len()),
        note,
    }
}

fn nonempty_label(label: &str, fallback: &str) -> String {
    let l = vocab::one_line(label);
    if l.is_empty() {
        fallback.to_string()
    } else {
        crate::upstream::truncate_chars(&l, 80)
    }
}

// ---- /search ---------------------------------------------------------------------

#[derive(Template)]
#[template(path = "core/search.html")]
struct SearchPage {
    ctx: PageCtx,
    outcome: SearchOutcome,
    modes: [Mode; 3],
}

async fn search(
    State(state): State<AppState>,
    user: SignedIn,
    Query(raw): Query<RawSearchQuery>,
) -> Result<Html<String>, AppError> {
    let params = SearchParams::from_raw(&raw);
    let api = user.api(&state);
    let outcome = search_view::run(&api, &state.links, &params).await?;
    let mut ctx = user.ctx;
    ctx.search_query = params.q.clone();
    render(&SearchPage {
        ctx,
        outcome,
        modes: Mode::ALL,
    })
}

// ---- /claim/:id --------------------------------------------------------------------

#[derive(Template)]
#[template(path = "core/claim.html")]
struct ClaimPage {
    ctx: PageCtx,
    view: ClaimView,
    og: Og,
    /// `(link, text)` of each claim action; empty unless they are turned on
    /// and the viewer has a session of their own, the only thing that can hold
    /// a write grant.
    actions: Vec<(String, &'static str)>,
}

impl ClaimPage {
    /// DS belief rows, empty when the belief section is unavailable.
    fn belief_rows(&self) -> Vec<(&'static str, String)> {
        self.view
            .belief
            .get()
            .map(ClaimView::belief_rows)
            .unwrap_or_default()
    }

    fn betp(&self) -> Option<f64> {
        self.view
            .belief
            .get()
            .and_then(|b| b.pignistic_prob)
            .filter(|p| p.is_finite())
    }

    fn betp_display(&self) -> String {
        fmt_prob(self.betp())
    }

    /// The displayed truth value (lensed when the reader picked a lens).
    fn truth(&self) -> Option<f64> {
        self.view.displayed_truth()
    }

    /// `(key, title, section)` for the two edge-based evidence lists.
    #[allow(clippy::type_complexity)]
    fn edge_sections(&self) -> [(&'static str, &'static str, &Degraded<Vec<EdgeEvidenceRow>>); 2] {
        [
            ("supporting", "Supporting evidence", &self.view.supporting),
            (
                "contradicting",
                "Contradicting evidence",
                &self.view.contradicting,
            ),
        ]
    }
}

/// Anonymous viewers: 200, a sign-in prompt and OG tags (plan §3.3). A
/// redirect would unfurl as the login page.
#[derive(Template)]
#[template(path = "core/claim_anon.html")]
struct ClaimAnonPage {
    ctx: PageCtx,
    id: Uuid,
    og: Og,
}

async fn claim(
    State(state): State<AppState>,
    caller: Caller,
    Path(raw): Path<String>,
    Query(raw_lens): Query<RawLensQuery>,
) -> Result<Html<String>, AppError> {
    let id = parse_claim_id(&raw)?;
    let canonical = state.links.absolute(&state.links.claim(id));

    if !caller.auth.is_signed_in() {
        // No upstream call: under tenancy an anonymous read 401s, so there is
        // nothing an unfurl could learn about this claim.
        let og = og_generic(canonical);
        return render(&ClaimAnonPage {
            ctx: caller.ctx,
            id,
            og,
        });
    }

    let lens = raw_lens.parse()?;
    let api = caller.api(&state);
    let view = compose(&api, &state.links, id, lens).await?;
    let og = og_for_claim(&view.claim, view.belief.get(), canonical);
    let actions = if state.config.claim_writes && caller.auth.session_id().is_some() {
        ClaimAction::ALL
            .map(|a| {
                let text = match a {
                    ClaimAction::Challenge => "Challenge",
                    ClaimAction::Label => "Edit labels",
                    ClaimAction::Supersede => "Supersede",
                };
                (state.links.claim_action(id, a), text)
            })
            .into()
    } else {
        Vec::new()
    };
    render(&ClaimPage {
        ctx: caller.ctx,
        view,
        og,
        actions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_communities_budget_is_a_third_of_the_upstream_timeout_capped() {
        assert_eq!(
            landing_communities_budget(Duration::from_millis(3_000)),
            Duration::from_secs(1)
        );
        assert_eq!(
            landing_communities_budget(Duration::from_secs(8)),
            LANDING_COMMUNITIES_BUDGET_CAP
        );
    }
}
