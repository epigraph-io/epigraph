//! The list-endpoint pagination convention: one request shape and one
//! envelope for NEW list endpoints.
//!
//! The convention in full (when a cursor is signed, what a cursor must never
//! encode, and which endpoints are legacy) is written down in
//! `docs/conventions/api-pagination.md` at the repository root. Read it before
//! adding a list endpoint. In brief:
//!
//! - The request takes `?after=<cursor>&limit=<n>` ([`PageParams`]); the
//!   response names the next page's `after` as `next_cursor`, `null` on the
//!   last page ([`Page`]). `limit` defaults to [`DEFAULT_LIMIT`] and is
//!   clamped into `[1, MAX_LIMIT]`, unless the endpoint documents its own
//!   bounds.
//! - [`Page`] is for NEW endpoints only. Existing endpoints keep their own
//!   envelopes (`claims`, `results`, ...): renaming a field their clients
//!   parse would be a breaking change, so they are not migrated onto it.
//! - A cursor is an unsigned keyset position
//!   (`epigraph_db::repos::claim::KeysetPosition`, read by
//!   [`PageParams::position`]). Sign a cursor only when it carries state
//!   beyond a row position, as `routes/search.rs::semantic_search`'s does.
//! - Never put into a cursor an id the caller may only count: when a response
//!   reports some rows only as a count, neither its cursor nor any query
//!   parameter carries their ids (`routes/privatization.rs::get_plan_items`
//!   pages by a position in a frozen order for that reason).
//!
//! `GET /api/v1/recall-events` (`routes/recall_events.rs`) is the first
//! adopter of [`Page`].

use serde::{Deserialize, Serialize};
use serde_with::{serde_as, DisplayFromStr, PickFirst};

#[cfg(feature = "db")]
use crate::errors::ApiError;
#[cfg(feature = "db")]
use epigraph_db::repos::claim::KeysetPosition;

/// The page size a new list endpoint serves when the request names none.
pub const DEFAULT_LIMIT: i64 = 20;

/// The largest page a new list endpoint serves; a larger `limit` is clamped,
/// not refused.
pub const MAX_LIMIT: i64 = 100;

/// The query parameters of a new list endpoint: `?after=<cursor>&limit=<n>`.
///
/// Flatten it into the endpoint's own query struct (`#[serde(flatten)]`) or
/// take it as the whole `Query<PageParams>`. Both parse `limit=7`: under
/// `flatten` serde hands the query string's values on as strings, which a
/// plain `Option<i64>` refuses, so `limit` also accepts its decimal string.
#[serde_as]
#[derive(Debug, Clone, Default, Deserialize)]
pub struct PageParams {
    /// The previous page's `next_cursor`, passed back unchanged; absent for
    /// the first page.
    pub after: Option<String>,
    /// The requested page size, clamped by [`Self::limit`].
    #[serde(default)]
    #[serde_as(as = "Option<PickFirst<(_, DisplayFromStr)>>")]
    pub limit: Option<i64>,
}

impl PageParams {
    /// The page size to serve: the requested size, or `default` when the
    /// request names none, clamped into `[1, max]`. A clamp is not an error.
    /// `default` is clamped too, so an endpoint's misconfigured default can
    /// neither exceed `max` nor serve an empty page. A `max` below 1 is
    /// treated as 1, so this never panics.
    #[must_use]
    pub fn limit(&self, default: i64, max: i64) -> i64 {
        self.limit.unwrap_or(default).clamp(1, max.max(1))
    }

    /// The keyset position `after` names, `None` for the first page.
    ///
    /// # Errors
    ///
    /// [`ApiError::ValidationError`] on field `after` (a 400) when the token
    /// is not one this API issued, so the client learns to pass
    /// `next_cursor` back unchanged rather than silently restarting.
    #[cfg(feature = "db")]
    pub fn position(&self) -> Result<Option<KeysetPosition>, ApiError> {
        self.after
            .as_deref()
            .map(|token| {
                KeysetPosition::decode(token).ok_or_else(|| ApiError::ValidationError {
                    field: "after".to_string(),
                    reason: "not a cursor this endpoint issued: pass back next_cursor unchanged"
                        .to_string(),
                })
            })
            .transpose()
    }
}

/// One page of a list endpoint: `{"items": [...], "next_cursor": ...}`.
///
/// `next_cursor` is the opaque token the client passes back as `?after=` for
/// the next page, and `null` on the last page. An endpoint that emits it only
/// when another row exists (by reading one row past the page) never makes a
/// client fetch an empty page to learn it is done.
#[derive(Debug, Clone, Serialize)]
pub struct Page<T> {
    /// The rows of this page, in the endpoint's documented order.
    pub items: Vec<T>,
    /// The `?after=` of the next page; `null` when there is none.
    pub next_cursor: Option<String>,
}

impl<T> Page<T> {
    /// Cut `rows`, read with one row past `limit`, into a page: when more
    /// than `limit` rows came back the extra row is dropped and `cursor_of`
    /// names the last row kept; otherwise there is no next page.
    #[must_use]
    pub fn from_overfetch(
        mut rows: Vec<T>,
        limit: usize,
        cursor_of: impl FnOnce(&T) -> String,
    ) -> Self {
        let more = rows.len() > limit;
        rows.truncate(limit);
        let next_cursor = if more {
            rows.last().map(cursor_of)
        } else {
            None
        };
        Self {
            items: rows,
            next_cursor,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Page, PageParams, DEFAULT_LIMIT, MAX_LIMIT};

    fn asking(limit: Option<i64>) -> PageParams {
        PageParams { after: None, limit }
    }

    #[test]
    fn limit_defaults_when_absent_and_clamps_into_one_to_max() {
        let served = |n| asking(n).limit(DEFAULT_LIMIT, MAX_LIMIT);
        assert_eq!(served(None), 20);
        assert_eq!(served(Some(0)), 1);
        assert_eq!(served(Some(-5)), 1);
        assert_eq!(served(Some(1)), 1);
        assert_eq!(served(Some(100)), 100);
        assert_eq!(served(Some(101)), 100);
        assert_eq!(served(Some(i64::MAX)), 100);
        assert_eq!(served(Some(i64::MIN)), 1);
        // An endpoint's own bounds win over the module defaults.
        assert_eq!(asking(None).limit(50, 200), 50);
        assert_eq!(asking(Some(150)).limit(50, 200), 150);
        // A degenerate max never panics.
        assert_eq!(asking(Some(5)).limit(1, 0), 1);
        // The default obeys the same bounds as a requested size.
        assert_eq!(asking(None).limit(200, 100), 100);
        assert_eq!(asking(None).limit(0, 100), 1);
        assert_eq!(asking(None).limit(-3, 100), 1);
    }

    #[test]
    fn page_params_parse_from_a_query_string() {
        let p: PageParams = serde_urlencoded::from_str("after=k1.5.abc&limit=7").unwrap();
        assert_eq!(p.after.as_deref(), Some("k1.5.abc"));
        assert_eq!(p.limit, Some(7));
        let empty: PageParams = serde_urlencoded::from_str("").unwrap();
        assert_eq!((empty.after, empty.limit), (None, None));
        assert!(serde_urlencoded::from_str::<PageParams>("limit=seven").is_err());
        // A JSON number still parses (the first arm of `limit`'s PickFirst).
        let json: PageParams = serde_json::from_str(r#"{"limit": 7}"#).unwrap();
        assert_eq!(json.limit, Some(7));
    }

    /// An endpoint with filters flattens `PageParams` into its own query
    /// struct, as the type's doc advises; `limit` must still parse there.
    #[derive(Debug, serde::Deserialize)]
    struct FilteredQuery {
        claim_id: Option<String>,
        #[serde(flatten)]
        paging: PageParams,
    }

    #[test]
    fn page_params_parse_when_flattened_into_an_endpoint_query() {
        let q: FilteredQuery =
            serde_urlencoded::from_str("claim_id=x&after=k1.5.abc&limit=7").unwrap();
        assert_eq!(q.claim_id.as_deref(), Some("x"));
        assert_eq!(q.paging.after.as_deref(), Some("k1.5.abc"));
        assert_eq!(q.paging.limit, Some(7));
        let negative: FilteredQuery = serde_urlencoded::from_str("limit=-5").unwrap();
        assert_eq!(negative.paging.limit(DEFAULT_LIMIT, MAX_LIMIT), 1);
        let bare: FilteredQuery = serde_urlencoded::from_str("claim_id=x").unwrap();
        assert_eq!((bare.paging.after, bare.paging.limit), (None, None));
        assert!(serde_urlencoded::from_str::<FilteredQuery>("limit=seven").is_err());
    }

    #[cfg(feature = "db")]
    #[test]
    fn position_reads_after_and_refuses_a_malformed_token() {
        use crate::errors::ApiError;
        use epigraph_db::repos::claim::KeysetPosition;

        let first = PageParams::default();
        assert_eq!(first.position().unwrap(), None);

        let p = KeysetPosition {
            created_at: chrono::DateTime::from_timestamp_micros(1_790_000_000_123_456).unwrap(),
            id: uuid::Uuid::parse_str("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0").unwrap(),
        };
        let next = PageParams {
            after: Some(p.encode()),
            limit: None,
        };
        assert_eq!(next.position().unwrap(), Some(p));

        for bad in ["", "k2.1.0f1e2d3c4b5a69788796a5b4c3d2e1f0", "k1.x.y"] {
            let forged = PageParams {
                after: Some(bad.to_string()),
                limit: None,
            };
            match forged.position() {
                Err(ApiError::ValidationError { field, reason }) => {
                    assert_eq!(field, "after");
                    assert!(
                        reason.contains("pass back next_cursor unchanged"),
                        "{reason}"
                    );
                }
                other => panic!("{bad:?} must be refused, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_full_overfetch_names_the_last_kept_row() {
        let page = Page::from_overfetch(vec![5, 4, 3], 2, |n| format!("c{n}"));
        assert_eq!(page.items, vec![5, 4]);
        assert_eq!(page.next_cursor.as_deref(), Some("c4"));
    }

    #[test]
    fn a_short_or_exact_read_is_the_last_page() {
        let exact = Page::from_overfetch(vec![5, 4], 2, |n| format!("c{n}"));
        assert_eq!(exact.items, vec![5, 4]);
        assert_eq!(exact.next_cursor, None);
        let empty = Page::<i32>::from_overfetch(vec![], 2, |n| format!("c{n}"));
        assert!(empty.items.is_empty());
        assert_eq!(empty.next_cursor, None);
    }

    #[test]
    fn the_envelope_serialises_null_at_the_end() {
        let page = Page::<i32>::from_overfetch(vec![1], 5, |n| n.to_string());
        assert_eq!(
            serde_json::to_value(&page).unwrap(),
            serde_json::json!({"items": [1], "next_cursor": null})
        );
    }
}
