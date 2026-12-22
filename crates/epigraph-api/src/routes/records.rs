//! `GET /r/:kind/:id`: the address of one record (backlog fd501d58).
//!
//! The provenance exports (`epigraph_engine::export::prov`) name each record
//! `<public base URL>/r/<kind>/<uuid>`. This route answers that address with
//! `303 See Other` to the record's JSON read route, for the kinds that have
//! one: `claim`, `agent` and `evidence`. Any other kind is 404, `edge` and
//! `trace` included: the exports name them, and no route reads one by id.
//!
//! It reads nothing, so it answers an unknown id exactly as a known one; the
//! route it points to decides what the caller may see. It sits on the
//! authenticated router, as those routes do.
//!
//! The `Location` is relative (`../../api/v1/...`), so it stays under the
//! path prefix a proxy mounts this API at.

use axum::{
    extract::Path,
    http::{header, StatusCode},
    response::IntoResponse,
};
use uuid::Uuid;

use crate::errors::ApiError;

/// The collection under `/api/v1` that reads one record of `kind` by id.
fn read_collection(kind: &str) -> Option<&'static str> {
    match kind {
        "claim" => Some("claims"),
        "agent" => Some("agents"),
        "evidence" => Some("evidence"),
        _ => None,
    }
}

/// `GET /r/:kind/:id`. See the module doc.
///
/// # Errors
/// 404 when no route reads a record of `kind`; 400 when `id` is not a UUID.
pub async fn see_record(
    Path((kind, id)): Path<(String, Uuid)>,
) -> Result<impl IntoResponse, ApiError> {
    let Some(collection) = read_collection(&kind) else {
        return Err(ApiError::NotFound {
            entity: "record".to_string(),
            id: id.to_string(),
        });
    };
    Ok((
        StatusCode::SEE_OTHER,
        [(header::LOCATION, format!("../../api/v1/{collection}/{id}"))],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request, routing::get, Router};
    use tower::ServiceExt;

    async fn answer(path: &str) -> (StatusCode, Option<String>) {
        let response = Router::new()
            .route("/r/:kind/:id", get(see_record))
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let location = response
            .headers()
            .get(header::LOCATION)
            .map(|v| v.to_str().unwrap().to_string());
        (response.status(), location)
    }

    #[tokio::test]
    async fn a_readable_kind_redirects_to_its_read_route() {
        let id = Uuid::new_v4();
        for (kind, collection) in [
            ("claim", "claims"),
            ("agent", "agents"),
            ("evidence", "evidence"),
        ] {
            let (status, location) = answer(&format!("/r/{kind}/{id}")).await;
            assert_eq!(status, StatusCode::SEE_OTHER);
            // Resolved as a client resolves it, at the root and under a prefix.
            for base in ["https://graph.example", "https://graph.example/epi"] {
                let at = reqwest::Url::parse(&format!("{base}/r/{kind}/{id}")).unwrap();
                assert_eq!(
                    at.join(location.as_deref().unwrap()).unwrap().as_str(),
                    format!("{base}/api/v1/{collection}/{id}")
                );
            }
        }
    }

    #[tokio::test]
    async fn a_kind_no_route_reads_is_not_found() {
        let id = Uuid::new_v4();
        for kind in ["edge", "trace", "claims", "group"] {
            let (status, location) = answer(&format!("/r/{kind}/{id}")).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{kind}");
            assert_eq!(location, None);
        }
        assert_eq!(answer("/r/claim/nope").await.0, StatusCode::BAD_REQUEST);
    }
}
