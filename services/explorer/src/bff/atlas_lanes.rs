//! `/bff/atlas/timeline/sources`: which source each claim of a Timeline page
//! came from, so the view can draw one lane per source (phase P3c). OWNED BY
//! THE ATLAS AREA.
//!
//! | Route | Upstream |
//! |---|---|
//! | `timeline/sources?ids=` | `GET /claims/:id` per id, for its `authored_by` block |
//!
//! The rules of `bff::atlas` hold: [`SignedIn`] and the viewer's own bearer,
//! `private, no-store` with no ETag, no belief figure. On top of them:
//!
//! - A claim's source is the one the kernel names in `authored_by`: the
//!   document whose ingest created the claim, else the person the filing
//!   agent was bound to, else that agent. A document that only repeats a
//!   claim is never its source, and nothing is read from labels or text.
//! - The kernel has no batch read of `authored_by`, so this is one read per
//!   claim. It is bounded: at most [`LANE_IDS_CAP`] ids a request, at most
//!   [`LANE_READS_AT_ONCE`] at a time (the upstream semaphore is shared by
//!   every viewer), inside the route budget. The page asks only when the
//!   viewer picks the lanes.
//! - `unavailable` lists every id without an answer. It is one list for "not
//!   readable", "absent", "failed" and "not reached", so it tells none of
//!   them apart. The first refusal or failure that is not about its own claim
//!   (a 429, a 5xx, a timeout) starts no more reads and sets `stopped`, so the
//!   page stops asking too. A 403 or 404 never sets it: that would tell a
//!   hidden claim from a claim without a source.

use std::collections::{BTreeMap, HashSet};

use axum::extract::{Query, State};
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::SignedIn;
use crate::bff::atlas::{bad, finish, present, route_deadline};
use crate::bff::atlas_provenance::{key_and_title, name_of};
use crate::error::AppError;
use crate::links::Links;
use crate::state::AppState;
use crate::upstream::atlas_provenance::{AuthorRef, AuthoredBy, ClaimRead};
use crate::upstream::UpstreamError;

/// Most ids per request (the page asks again for the rest).
pub const LANE_IDS_CAP: usize = 25;
/// Most claim reads in flight for one request.
pub const LANE_READS_AT_ONCE: usize = 3;

pub fn routes() -> Router<AppState> {
    Router::new().route("/bff/atlas/timeline/sources", get(lane_sources))
}

#[derive(Deserialize, Default)]
struct LaneParams {
    ids: Option<String>,
}

/// One source, once per answer.
#[derive(Debug, Clone, Serialize, PartialEq)]
struct LaneSource {
    /// `paper:<id>`, `person:<id>` or `agent:<id>`.
    key: String,
    kind: &'static str,
    id: Uuid,
    /// The document's title or the display name; `null` when it has none.
    name: Option<String>,
    /// The document's key; `null` for a person or an agent.
    doi: Option<String>,
    /// Only for a key that parses as a DOI.
    doi_href: Option<String>,
    /// The Explorer's agent page; `null` for a document.
    href: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
struct LaneClaim {
    id: Uuid,
    /// A `key` of `sources`.
    source: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
struct LaneBody {
    /// In the order asked.
    claims: Vec<LaneClaim>,
    sources: Vec<LaneSource>,
    unavailable: Vec<Uuid>,
    /// The reads ended early: overload, a failure or the route budget.
    stopped: bool,
}

/// Comma-separated UUIDs, each kept once: 1 to [`LANE_IDS_CAP`] of them.
fn parse_ids(raw: Option<&str>) -> Result<Vec<Uuid>, AppError> {
    let raw = present(raw).ok_or_else(|| bad("ids"))?;
    let mut seen = HashSet::new();
    let mut ids = Vec::new();
    for part in raw.split(',') {
        let id = Uuid::parse_str(part.trim()).map_err(|_| bad("ids"))?;
        if seen.insert(id) {
            ids.push(id);
        }
        if ids.len() > LANE_IDS_CAP {
            return Err(bad("ids"));
        }
    }
    Ok(ids)
}

fn agent_source(kind: &'static str, a: &AuthorRef, links: &Links) -> LaneSource {
    LaneSource {
        key: format!("{kind}:{}", a.id),
        kind,
        id: a.id,
        name: name_of(a.display_name.as_deref()),
        doi: None,
        doi_href: None,
        href: Some(links.agent(a.id)),
    }
}

/// The source the kernel's block names, or `None` for no block or one this
/// build cannot read.
fn source_of(read: &ClaimRead, links: &Links) -> Option<LaneSource> {
    let raw = read.authored_by.clone().filter(|v| !v.is_null())?;
    match serde_json::from_value(raw) {
        Ok(AuthoredBy::Literature { paper, .. }) => {
            let (doi_href, doi, name) = key_and_title(&paper);
            Some(LaneSource {
                key: format!("paper:{}", paper.paper.id),
                kind: "paper",
                id: paper.paper.id,
                name,
                doi,
                doi_href,
                href: None,
            })
        }
        Ok(AuthoredBy::Agent { agent, human, .. }) => Some(match human {
            Some(h) => agent_source("person", &h, links),
            None => agent_source("agent", &agent, links),
        }),
        Ok(AuthoredBy::Unknown) => None,
        Err(e) => {
            tracing::info!(error = %e, "authored_by block not decodable");
            None
        }
    }
}

async fn lane_sources(
    State(state): State<AppState>,
    user: SignedIn,
    Query(p): Query<LaneParams>,
) -> Result<Response, AppError> {
    let ids = parse_ids(p.ids.as_deref())?;
    let deadline = route_deadline(&state);
    let api = user.api(&state);

    let mut claims = Vec::new();
    let mut sources: BTreeMap<String, LaneSource> = BTreeMap::new();
    let mut stop = false;
    for chunk in ids.chunks(LANE_READS_AT_ONCE) {
        stop = stop || tokio::time::Instant::now() >= deadline;
        if stop {
            break;
        }
        let reads = futures::future::join_all(
            chunk
                .iter()
                .map(|id| tokio::time::timeout_at(deadline, api.claim_read(*id))),
        )
        .await;
        for (id, read) in chunk.iter().zip(reads) {
            match read {
                Ok(Ok(read)) => {
                    if let Some(s) = source_of(&read, &state.links) {
                        claims.push(LaneClaim {
                            id: *id,
                            source: s.key.clone(),
                        });
                        sources.entry(s.key.clone()).or_insert(s);
                    }
                }
                Ok(Err(
                    e @ (UpstreamError::SessionExpired | UpstreamError::Unauthorized { .. }),
                )) => return Err(e.into()),
                Ok(Err(UpstreamError::NotFound { .. } | UpstreamError::Forbidden { .. })) => {}
                Ok(Err(e)) => {
                    tracing::warn!(error = %e, "lane source read failed; stopping");
                    stop = true;
                }
                Err(_) => stop = true,
            }
        }
    }
    let answered: HashSet<Uuid> = claims.iter().map(|c| c.id).collect();
    finish(&LaneBody {
        unavailable: ids.into_iter().filter(|i| !answered.contains(i)).collect(),
        claims,
        sources: sources.into_values().collect(),
        stopped: stop,
    })
}
