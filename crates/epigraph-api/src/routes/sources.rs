//! `GET /api/v1/sources/overview`: who said what, across the corpus or one
//! theme (backlog da4a8bc1).
//!
//! Before this route a client asked `/agents/:id/claims` per agent and
//! `/claims/by-labels?labels=doi:X` per paper, and could not list the sources
//! of a theme at all. This answers it in one cursor-paged read:
//!
//! ```text
//! GET /api/v1/sources/overview?theme_id=&kind=&after=&limit=&include_people=
//! {
//!   "sources": [
//!     {"kind": "paper", "id": "…", "doi": "10.…", "title": "…",
//!      "authors": [{"id": "…", "display_name": "…", "pending_countersign": false}],
//!      "authors_truncated": false, "claim_count": 12},
//!     {"kind": "agent", "id": "…", "display_name": "…", "claim_count": 4},
//!     {"kind": "web", "domain": "example.org", "claim_count": 2}
//!   ],
//!   "next_cursor": null
//! }
//! ```
//!
//! `sources` is grouped by kind (`paper`, then `agent`, then `web`), and
//! within a kind ordered by `claim_count` descending. What each kind counts,
//! and the cursor's stability, are in `epigraph_db::repos::sources`.
//!
//! # What a viewer cannot read is not counted
//!
//! There is no redaction pass. Every statement splices the caller's viewer
//! into `claims`, `edges` and `evidence`, on the caller's stamped connection,
//! so `claim_count` is the number of current claims the caller could list one
//! at a time, and a source with no such claim is absent. There is no `total`:
//! the only numbers served are those per-source counts.
//!
//! # Parameters
//!
//! * `theme_id`: only claims with `claims.theme_id` equal to it.
//! * `kind`: `paper`, `agent` or `web`; only that kind.
//! * `limit`: 1..=200, default 50.
//! * `after`: the previous page's `next_cursor`, with the same `theme_id` and
//!   `kind`.
//! * `include_people`: `true` adds to each `agent` source the people it filed
//!   those claims for, `"people": [{"id": "…", "display_name": "…"}]`, and
//!   `"people_truncated"`. Only with `theme_id`: the look-up is one call per
//!   claim, so it is not offered over the whole corpus. When the look-up runs
//!   past its own bound, the page has no `people` and says
//!   `"people_unavailable": true`.
//!
//! `GET /api/v1/atlas/maps/:map/themes/:theme_id/sources`
//! (`routes::atlas_maps`) answers the same body for the claims an Atlas map
//! draws, always with the people.
//!
//! An empty value (`?theme_id=&kind=`) is the parameter left out. A value that
//! does not parse is a 400.
//!
//! # Time bound
//!
//! Each statement of a page runs under
//! [`epigraph_db::SOURCES_OVERVIEW_STATEMENT_TIMEOUT`]. A page that runs past
//! it is a 503 telling the caller to narrow the read with `theme_id`; any
//! other read failure is an opaque 500. The look-up of people has a shorter
//! bound, [`epigraph_db::SOURCE_PEOPLE_STATEMENT_TIMEOUT`], and running past
//! it costs the page its people only.
//!
//! All SQL lives in `epigraph_db` (`SourceOverviewRepository::page`).

use crate::errors::ApiError;
use crate::state::AppState;
use axum::{extract::State, Json};

#[cfg(feature = "db")]
use crate::middleware::bearer::ViewerExtractor;
#[cfg(feature = "db")]
use axum::extract::Query;
#[cfg(feature = "db")]
use epigraph_db::{
    SourceCursor, SourceDetail, SourceKind, SourceOverviewRepository, SourcePage, SourceQuery,
    SourceScope, SOURCES_OVERVIEW_STATEMENT_TIMEOUT, SOURCES_PAGE_DEFAULT, SOURCES_PAGE_MAX,
};
#[cfg(feature = "db")]
use serde::{Deserialize, Serialize};
#[cfg(feature = "db")]
use uuid::Uuid;

/// Query of `GET /api/v1/sources/overview`. Strings, so an empty value reads
/// as absent and a bad one is refused by name.
#[cfg(feature = "db")]
#[derive(Debug, Deserialize)]
pub struct SourcesOverviewQuery {
    #[serde(default)]
    pub theme_id: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub after: Option<String>,
    #[serde(default)]
    pub limit: Option<String>,
    #[serde(default)]
    pub include_people: Option<String>,
}

/// The part of the query the page itself is asked with, parsed.
#[cfg(feature = "db")]
#[derive(Debug)]
pub(crate) struct SourcesPageParams {
    pub kind: Option<SourceKind>,
    pub after: Option<SourceCursor>,
    pub limit: i64,
}

/// One listed author of a paper source.
#[cfg(feature = "db")]
#[derive(Debug, Serialize)]
pub struct SourceAuthorOut {
    pub id: Uuid,
    pub display_name: Option<String>,
    /// An ingester's word awaiting the person's countersignature.
    pub pending_countersign: bool,
}

/// One source, tagged by `kind`.
#[cfg(feature = "db")]
#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SourceOut {
    Paper {
        id: Uuid,
        doi: String,
        title: Option<String>,
        authors: Vec<SourceAuthorOut>,
        authors_truncated: bool,
        claim_count: i64,
    },
    Agent {
        id: Uuid,
        display_name: Option<String>,
        /// The people the agent filed the counted claims for, most claims
        /// first. Absent unless asked for.
        #[serde(skip_serializing_if = "Option::is_none")]
        people: Option<Vec<SourcePersonOut>>,
        /// The people listed may not be all of them. Present with `people`.
        #[serde(skip_serializing_if = "Option::is_none")]
        people_truncated: Option<bool>,
        claim_count: i64,
    },
    Web {
        domain: String,
        claim_count: i64,
    },
}

/// One person an agent filed for.
#[cfg(feature = "db")]
#[derive(Debug, Serialize)]
pub struct SourcePersonOut {
    pub id: Uuid,
    pub display_name: Option<String>,
}

/// Response body.
#[cfg(feature = "db")]
#[derive(Debug, Serialize)]
pub struct SourcesOverviewResponse {
    pub sources: Vec<SourceOut>,
    /// `null` on the last page; otherwise pass it back as `after`.
    pub next_cursor: Option<String>,
    /// `true` when the people were asked for and could not be looked up in
    /// time; absent otherwise.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub people_unavailable: bool,
}

/// A parameter's value, with an empty or blank one read as absent.
#[cfg(feature = "db")]
fn present(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

#[cfg(feature = "db")]
fn bad_param(field: &str, reason: &str) -> ApiError {
    ApiError::ValidationError {
        field: field.to_string(),
        reason: reason.to_string(),
    }
}

/// The answer to a failed overview read: a 503 when a statement ran past
/// [`epigraph_db::SOURCES_OVERVIEW_STATEMENT_TIMEOUT`] (`57014
/// query_canceled`), telling the caller to narrow by `theme_id`, else an
/// opaque 500. Either way the driver's error is logged, never answered.
#[cfg(feature = "db")]
#[must_use]
pub fn overview_read_failed(e: &epigraph_db::DbError) -> ApiError {
    tracing::error!(
        target: "tenancy.scoped_read",
        error = %e,
        handler = "sources_overview",
        "sources overview read failed"
    );
    let canceled = matches!(
        e,
        epigraph_db::DbError::QueryFailed { source }
            if source
                .as_database_error()
                .and_then(sqlx::error::DatabaseError::code)
                .as_deref()
                == Some("57014")
    );
    if canceled {
        ApiError::ServiceUnavailable {
            service: "sources overview (the read ran past its time bound; narrow it with \
                      theme_id)"
                .to_string(),
        }
    } else {
        ApiError::InternalError {
            message: "Failed to read the sources overview".to_string(),
        }
    }
}

/// `kind`, `after` and `limit` of a sources page, or the 400 naming the bad one.
#[cfg(feature = "db")]
pub(crate) fn sources_page_params(q: &SourcesOverviewQuery) -> Result<SourcesPageParams, ApiError> {
    let kind = match present(q.kind.as_deref()) {
        None => None,
        Some(s) => Some(
            SourceKind::parse(s)
                .ok_or_else(|| bad_param("kind", "expected `paper`, `agent` or `web`"))?,
        ),
    };
    let after = match present(q.after.as_deref()) {
        None => None,
        Some(s) => {
            Some(SourceCursor::decode(s).ok_or_else(|| bad_param("after", "not a valid cursor"))?)
        }
    };
    if let (Some(k), Some(c)) = (kind, after.as_ref()) {
        if c.kind != k {
            return Err(bad_param(
                "after",
                "the cursor is from a page of another `kind`",
            ));
        }
    }
    let limit = match present(q.limit.as_deref()) {
        None => SOURCES_PAGE_DEFAULT,
        Some(s) => s
            .parse::<i64>()
            .map_err(|_| bad_param("limit", "not an integer"))?
            .clamp(1, SOURCES_PAGE_MAX),
    };
    Ok(SourcesPageParams { kind, after, limit })
}

/// A page as the wire carries it.
#[cfg(feature = "db")]
pub(crate) fn sources_response(page: SourcePage) -> SourcesOverviewResponse {
    let sources = page
        .sources
        .into_iter()
        .map(|s| {
            let claim_count = s.claim_count;
            match s.detail {
                SourceDetail::Paper {
                    id,
                    doi,
                    title,
                    authors,
                    authors_truncated,
                } => SourceOut::Paper {
                    id,
                    doi,
                    title,
                    authors: authors
                        .into_iter()
                        .map(|a| SourceAuthorOut {
                            id: a.agent_id,
                            display_name: a.display_name,
                            pending_countersign: a.pending_countersign,
                        })
                        .collect(),
                    authors_truncated,
                    claim_count,
                },
                SourceDetail::Agent {
                    id,
                    display_name,
                    people,
                } => SourceOut::Agent {
                    id,
                    display_name,
                    people_truncated: people.as_ref().map(|p| p.truncated),
                    people: people.map(|p| {
                        p.people
                            .into_iter()
                            .map(|h| SourcePersonOut {
                                id: h.agent_id,
                                display_name: h.display_name,
                            })
                            .collect()
                    }),
                    claim_count,
                },
                SourceDetail::Web { domain } => SourceOut::Web {
                    domain,
                    claim_count,
                },
            }
        })
        .collect();
    SourcesOverviewResponse {
        sources,
        next_cursor: page.next.map(|c| c.encode()),
        people_unavailable: page.people_unavailable,
    }
}

/// `GET /api/v1/sources/overview`
///
/// The sources of the current claims the caller may read, grouped by kind,
/// each with the caller's own claim count, one page at a time.
///
/// # Errors
/// 400 for a malformed parameter; 503 when the page ran past its time bound;
/// 500 when a read fails.
#[cfg(feature = "db")]
pub async fn sources_overview(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Query(q): Query<SourcesOverviewQuery>,
) -> Result<Json<SourcesOverviewResponse>, ApiError> {
    // Validate everything before touching the database.
    let theme_id = match present(q.theme_id.as_deref()) {
        None => None,
        Some(s) => Some(Uuid::parse_str(s).map_err(|_| bad_param("theme_id", "not a UUID"))?),
    };
    let people = match present(q.include_people.as_deref()) {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => return Err(bad_param("include_people", "expected `true` or `false`")),
    };
    if people && theme_id.is_none() {
        return Err(bad_param("include_people", "needs `theme_id`"));
    }
    let params = sources_page_params(&q)?;

    // The caller's stamped connection: every statement of the page runs under
    // the session GUCs migration 077's policies read.
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "sources_overview",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    let page = SourceOverviewRepository::page_bounded(
        &mut read,
        &viewer,
        &SourceQuery {
            scope: theme_id.map_or(SourceScope::All, SourceScope::Theme),
            kind: params.kind,
            after: params.after.as_ref(),
            limit: params.limit,
            people,
        },
        SOURCES_OVERVIEW_STATEMENT_TIMEOUT,
    )
    .await
    .map_err(|e| overview_read_failed(&e))?;

    crate::routes::finish_scoped_read(read, "sources_overview").await?;

    Ok(Json(sources_response(page)))
}

/// Sources overview (placeholder - no database)
#[cfg(not(feature = "db"))]
pub async fn sources_overview(
    State(_state): State<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Err(ApiError::ServiceUnavailable {
        service: "Sources overview requires database".to_string(),
    })
}
