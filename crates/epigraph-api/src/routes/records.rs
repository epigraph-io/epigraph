//! `GET /r/:kind/:id`: the address of one record (backlog fd501d58, 11855c7e).
//!
//! The provenance exports (`epigraph_engine::export::prov`) name each record
//! `<public base URL>/r/<kind>/<uuid>`. This route answers that address with
//! `303 See Other` to where the record is read, for the kinds of [`KINDS`].
//! Any other kind is 404, `trace` included: the exports name it, and no route
//! reads one by id.
//!
//! # Which form
//!
//! `Accept` chooses. JSON is the record's read route under `/api/v1`, and is
//! what a request with no preference gets. HTML is its Explorer page, offered
//! for the kinds that have one while the server is configured with the
//! Explorer's address ([`EXPLORER_BASE_URL_ENV`]). A request that accepts
//! neither is 406: JSON-LD, with a profile or without, is among the types
//! nothing here serves yet.
//!
//! # Which version
//!
//! `?v=<content_hash>` pins a claim to one content. The pin is checked against
//! the claim the caller reads, and answered as the unpinned address is when it
//! holds. A claim's wording changes by supersession, which leaves the old
//! claim and its hash in place, so a pin keeps resolving afterwards; the
//! answer then names the successor in
//! `Link: <…>; rel="successor-version"`, for a caller who may read it. The
//! successor comes from the claim's typed retirement record; a superseded
//! claim without one is answered with no `Link`. Sealing a claim replaces its
//! hash: a pin taken before is 404 while it is sealed. The other kinds have
//! no content hash that stays put, so a pin on one is 400.
//!
//! # What an answer discloses
//!
//! The kind, the pin's shape and the form are decided before anything is read,
//! so they do not depend on the id. Without a pin nothing is read at all: an
//! unknown id is answered as a known one, and the route pointed to decides what
//! the caller may see. With a pin, an unknown id, a claim the caller cannot
//! read and a pin that does not match are the same 404. The route sits on the
//! authenticated router, as the read routes do.
//!
//! The JSON `Location` and the `Link` are relative (`../../api/v1/...`), so
//! they stay under the path prefix a proxy mounts this API at.

use axum::{
    extract::{FromRequestParts, Path, Query, State},
    http::{header, request::Parts, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use epigraph_engine::export::prov::RecordIriBase;
use serde::Deserialize;
use uuid::Uuid;

use crate::errors::ApiError;
use crate::middleware::bearer::ViewerExtractor;
use crate::state::AppState;

/// The Explorer's public address, whose pages are the HTML form of a record.
/// Unset, no record address offers HTML.
pub const EXPLORER_BASE_URL_ENV: &str = "EPIGRAPH_EXPLORER_BASE_URL";

/// Parse a configured [`EXPLORER_BASE_URL_ENV`].
///
/// # Errors
/// As [`RecordIriBase::parse`]; when the value is not ASCII, which a
/// `Location` header cannot carry; and when its host or port is not one a
/// browser can open.
pub fn parse_explorer_base(raw: &str) -> Result<RecordIriBase, String> {
    let base = RecordIriBase::parse(raw)?;
    if !base.as_str().is_ascii() {
        return Err(format!(
            "it must be ASCII to go in a Location header, got {raw:?}"
        ));
    }
    let url = url::Url::parse(base.as_str())
        .map_err(|e| format!("it is not a URL a browser can open ({e}), got {raw:?}"))?;
    // What the URL parser lets through: `https://x:`, port 0, `https://a..b`.
    let authority = base.as_str().split('/').nth(2).unwrap_or_default();
    let host = url.host_str().unwrap_or_default();
    if authority.ends_with(':') || url.port() == Some(0) || host.split('.').any(str::is_empty) {
        return Err(format!("its host or port is incomplete, got {raw:?}"));
    }
    Ok(base)
}

/// How one kind of record is reached.
struct Kind {
    /// The `<kind>` of its address.
    name: &'static str,
    /// The collection under `/api/v1` that reads one by id.
    collection: &'static str,
    /// The Explorer shows one at `/<kind>/<id>`.
    page: bool,
    /// Its content hash never changes in place by an edit, so `?v=` can pin it.
    pinnable: bool,
}

/// The kinds with an address.
const KINDS: &[Kind] = &[
    kind("claim", "claims", true, true),
    kind("agent", "agents", true, false),
    kind("evidence", "evidence", true, false),
    kind("edge", "edges", false, false),
    kind("paper", "papers", false, false),
    kind("run", "experiments", false, false),
    kind("analysis", "analyses", false, false),
];

const fn kind(name: &'static str, collection: &'static str, page: bool, pinnable: bool) -> Kind {
    Kind {
        name,
        collection,
        page,
        pinnable,
    }
}

/// The form a request asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Json,
    Html,
}

/// The weight (thousandths) `accept` gives `kind/subtype`: that of the most
/// specific range matching it (RFC 9110 section 12.5.1), 0 when none does. A
/// range with a parameter other than `charset` asks for a variant nothing here
/// serves, so it matches nothing; one that does not parse is skipped.
fn weight(accept: &str, kind: &str, subtype: &str) -> u16 {
    let mut best = (0, 0);
    'ranges: for range in accept.split(',') {
        let mut parts = range.split(';').map(str::trim);
        let Some((k, s)) = parts.next().and_then(|m| m.split_once('/')) else {
            continue;
        };
        let specificity = match (k, s) {
            ("*", "*") => 1,
            (k, "*") if k.eq_ignore_ascii_case(kind) => 2,
            (k, s) if k.eq_ignore_ascii_case(kind) && s.eq_ignore_ascii_case(subtype) => 3,
            _ => continue,
        };
        let mut q = 1000;
        for parameter in parts {
            let (name, value) = parameter.split_once('=').unwrap_or((parameter, ""));
            if name.trim().eq_ignore_ascii_case("q") {
                match value.trim().parse::<f32>() {
                    // In range, so the product is within 0..=1000.
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    Ok(v) if (0.0..=1.0).contains(&v) => q = (v * 1000.0).round() as u16,
                    _ => continue 'ranges,
                }
                // What follows the weight is an extension, not the type's.
                break;
            }
            if !name.is_empty() && !name.trim().eq_ignore_ascii_case("charset") {
                continue 'ranges;
            }
        }
        if specificity > best.0 {
            best = (specificity, q);
        }
    }
    best.1
}

/// The form `accept` prefers of those offered; JSON on a tie. `None`: it
/// accepts neither.
fn negotiate(accept: &str, html_offered: bool) -> Option<Form> {
    if accept.trim().is_empty() {
        return Some(Form::Json);
    }
    let json = weight(accept, "application", "json");
    let html = if html_offered {
        weight(accept, "text", "html")
    } else {
        0
    };
    match (json, html) {
        (0, 0) => None,
        (json, html) if html > json => Some(Form::Html),
        _ => Some(Form::Json),
    }
}

/// The `Accept` of a request, its repeated lines joined.
fn accept_of(headers: &HeaderMap) -> String {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .map(|v| String::from_utf8_lossy(v.as_bytes()))
        .collect::<Vec<_>>()
        .join(",")
}

/// `?v=`, a content hash in hex.
#[derive(Debug, Deserialize)]
pub struct Pin {
    v: Option<String>,
}

fn parse_pin(raw: &str) -> Result<[u8; 32], ApiError> {
    let mut hash = [0; 32];
    hex::decode_to_slice(raw, &mut hash).map_err(|_| ApiError::BadRequest {
        message: "v must be a content hash: 64 hexadecimal digits".to_string(),
    })?;
    Ok(hash)
}

fn not_found(id: Uuid) -> ApiError {
    ApiError::NotFound {
        entity: "record".to_string(),
        id: id.to_string(),
    }
}

/// Where a request is sent, decided from the request alone.
#[derive(Debug)]
struct Target {
    location: String,
    /// The content the record must have for the answer to stand.
    pin: Option<[u8; 32]>,
}

/// `None`: no form the request accepts is offered.
fn target(
    name: &str,
    id: Uuid,
    pin: Option<&str>,
    accept: &str,
    explorer: Option<&RecordIriBase>,
) -> Result<Option<Target>, ApiError> {
    let kind = KINDS
        .iter()
        .find(|k| k.name == name)
        .ok_or_else(|| not_found(id))?;
    let pin = match pin {
        Some(_) if !kind.pinnable => {
            return Err(ApiError::BadRequest {
                message: format!("a {name} address takes no v: only a claim's version is pinned"),
            })
        }
        Some(raw) => Some(parse_pin(raw)?),
        None => None,
    };
    let explorer = explorer.filter(|_| kind.page);
    Ok(negotiate(accept, explorer.is_some()).map(|form| Target {
        location: match (form, explorer) {
            (Form::Html, Some(base)) => format!("{}/{name}/{id}", base.as_str()),
            _ => format!("../../api/v1/{}/{id}", kind.collection),
        },
        pin,
    }))
}

/// Check `pin` against claim `id` as the caller reads it, and return the claim
/// that replaced it, when the caller may read that one too.
async fn check_pin(
    state: &AppState,
    viewer: &epigraph_db::Viewer,
    id: Uuid,
    pin: [u8; 32],
) -> Result<Option<Uuid>, ApiError> {
    use epigraph_db::ClaimRepository;
    let mut read = crate::routes::open_scoped_read(state, viewer, "see_record").await?;
    let claim = ClaimRepository::get_by_id_with_labels(
        &mut *read,
        viewer,
        epigraph_core::ClaimId::from_uuid(id),
    )
    .await?;
    if claim.is_none_or(|(claim, _)| claim.content_hash != pin) {
        return Err(not_found(id));
    }
    let retired = ClaimRepository::retirement_record(&mut *read, viewer, id).await?;
    crate::routes::finish_scoped_read(read, "see_record").await?;
    // A newer version of the same statement. A retraction, a duplicate mark
    // and a merge point at a different claim, which succeeds nothing.
    Ok(retired
        .filter(|r| {
            r.kind == epigraph_db::repos::claim::RETIRED_KIND_REVISION || r.kind == "replaced"
        })
        .and_then(|r| r.retired_into))
}

async fn answer(
    state: &AppState,
    name: &str,
    id: Uuid,
    pin: Option<&str>,
    parts: &mut Parts,
) -> Result<Response, ApiError> {
    let accept = accept_of(&parts.headers);
    let Some(target) = target(name, id, pin, &accept, state.explorer_base.as_ref())? else {
        return Ok((
            StatusCode::NOT_ACCEPTABLE,
            axum::Json(serde_json::json!({
                "error": "NotAcceptable",
                "message": "this address is served as application/json, or as text/html where \
                            the record has a page; no other type or profile is available",
            })),
        )
            .into_response());
    };
    let successor = match target.pin {
        Some(pin) => {
            let ViewerExtractor(viewer) = ViewerExtractor::from_request_parts(parts, state).await?;
            check_pin(state, &viewer, id, pin).await?
        }
        None => None,
    };
    let mut response =
        (StatusCode::SEE_OTHER, [(header::LOCATION, target.location)]).into_response();
    if let Some(successor) = successor {
        // A UUID and ASCII text: always a valid header value.
        if let Ok(link) =
            HeaderValue::try_from(format!("<../claim/{successor}>; rel=\"successor-version\""))
        {
            response.headers_mut().insert(header::LINK, link);
        }
    }
    Ok(response)
}

/// `GET /r/:kind/:id`. See the module doc.
///
/// # Errors
/// 404 when `kind` has no address, and when a pinned claim is unknown, not
/// readable by the caller or of other content; 400 when `id` is not a UUID, or
/// `v` is not a content hash or pins a kind that has none; 406 when no form
/// the request accepts is offered.
pub async fn see_record(
    State(state): State<AppState>,
    Path((kind, id)): Path<(String, Uuid)>,
    Query(pin): Query<Pin>,
    mut parts: Parts,
) -> Response {
    let mut response = answer(&state, &kind, id, pin.v.as_deref(), &mut parts)
        .await
        .into_response();
    let headers = response.headers_mut();
    // A pinned answer depends on who asks, and every answer on what it accepts.
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    headers.insert(
        header::VARY,
        HeaderValue::from_static("Authorization, Accept"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "00112233445566778899aabbccddeeff00112233445566778899AABBCCDDEEFF";
    /// What a browser sends for a page.
    const BROWSER: &str =
        "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,*/*;q=0.8";

    fn explorer() -> RecordIriBase {
        parse_explorer_base("https://explorer.example/app/").unwrap()
    }

    fn location(name: &str, id: Uuid, accept: &str, base: Option<&RecordIriBase>) -> String {
        target(name, id, None, accept, base)
            .unwrap()
            .expect("acceptable")
            .location
    }

    #[test]
    fn an_addressed_kind_points_at_its_read_route() {
        let id = Uuid::new_v4();
        for (name, collection) in [
            ("claim", "claims"),
            ("agent", "agents"),
            ("evidence", "evidence"),
            ("edge", "edges"),
            ("paper", "papers"),
            ("run", "experiments"),
            ("analysis", "analyses"),
        ] {
            let location = location(name, id, "", None);
            // Resolved as a client resolves it, at the root and under a prefix.
            for base in ["https://graph.example", "https://graph.example/epi"] {
                let at = reqwest::Url::parse(&format!("{base}/r/{name}/{id}?v={HASH}")).unwrap();
                assert_eq!(
                    at.join(&location).unwrap().as_str(),
                    format!("{base}/api/v1/{collection}/{id}")
                );
            }
        }
    }

    #[test]
    fn a_kind_without_an_address_is_not_found_whatever_else_is_asked() {
        for name in ["trace", "claims", "group", "Claim", ""] {
            for (pin, accept) in [(None, ""), (Some("junk"), "image/png")] {
                let refused = target(name, Uuid::new_v4(), pin, accept, None).unwrap_err();
                assert!(matches!(refused, ApiError::NotFound { .. }), "{name}");
            }
        }
    }

    #[test]
    fn a_page_is_offered_for_the_kinds_the_explorer_shows() {
        let id = Uuid::new_v4();
        let base = explorer();
        for name in ["claim", "agent", "evidence"] {
            assert_eq!(
                location(name, id, BROWSER, Some(&base)),
                format!("https://explorer.example/app/{name}/{id}")
            );
            assert!(location(name, id, BROWSER, None).starts_with("../../api/v1/"));
        }
        for name in ["edge", "paper", "run", "analysis"] {
            assert!(location(name, id, BROWSER, Some(&base)).starts_with("../../api/v1/"));
            let html_only = target(name, id, None, "text/html", Some(&base)).unwrap();
            assert!(html_only.is_none(), "{name}");
        }
    }

    #[test]
    fn accept_chooses_the_form() {
        use Form::{Html, Json};
        for (accept, with_page, without) in [
            ("", Some(Json), Some(Json)),
            ("*/*", Some(Json), Some(Json)),
            ("application/json", Some(Json), Some(Json)),
            ("Application/JSON; charset=utf-8", Some(Json), Some(Json)),
            ("application/*", Some(Json), Some(Json)),
            ("text/html", Some(Html), None),
            ("text/*", Some(Html), None),
            (BROWSER, Some(Html), Some(Json)),
            ("text/html;q=0.5, application/json", Some(Json), Some(Json)),
            ("application/json;q=0.5, text/html", Some(Html), Some(Json)),
            // The most specific range decides, wherever it stands.
            ("application/json;q=0, */*", Some(Html), None),
            ("*/*, application/json;q=0", Some(Html), None),
            ("text/html;q=0, */*;q=0.1", Some(Json), Some(Json)),
            ("*/*;q=0", None, None),
            // Nothing here is JSON-LD or has a profile.
            ("application/ld+json", None, None),
            (
                "application/ld+json;profile=\"https://p.example/x\"",
                None,
                None,
            ),
            (
                "application/json;profile=\"https://p.example/x\"",
                None,
                None,
            ),
            (
                "application/ld+json, application/json;q=0.1",
                Some(Json),
                Some(Json),
            ),
            // A weight that is no weight, and a range that is no range.
            ("application/json;q=2", None, None),
            ("application/json;q=NaN", None, None),
            ("json", None, None),
            ("json, application/json", Some(Json), Some(Json)),
        ] {
            assert_eq!(negotiate(accept, true), with_page, "{accept:?}");
            assert_eq!(negotiate(accept, false), without, "{accept:?}");
        }
    }

    #[test]
    fn repeated_accept_lines_are_one_list() {
        let mut headers = HeaderMap::new();
        headers.append(header::ACCEPT, HeaderValue::from_static("image/png"));
        headers.append(header::ACCEPT, HeaderValue::from_static("text/html"));
        assert_eq!(negotiate(&accept_of(&headers), true), Some(Form::Html));
    }

    #[test]
    fn a_pin_is_a_claims_content_hash() {
        let id = Uuid::new_v4();
        let pinned = |name: &str, v: &str| target(name, id, Some(v), "", None);
        let got = pinned("claim", HASH).unwrap().unwrap();
        assert_eq!(got.pin.map(hex::encode), Some(HASH.to_lowercase()));
        for bad in ["", "00", &HASH[1..], &format!("{HASH}00"), &"zz".repeat(32)] {
            let refused = pinned("claim", bad).unwrap_err();
            assert!(matches!(refused, ApiError::BadRequest { .. }), "{bad:?}");
        }
        for kind in KINDS.iter().filter(|k| k.name != "claim") {
            let refused = pinned(kind.name, HASH).unwrap_err();
            assert!(
                matches!(refused, ApiError::BadRequest { .. }),
                "{}",
                kind.name
            );
        }
    }

    #[test]
    fn an_explorer_address_goes_in_a_location() {
        for bad in [
            "",
            "explorer.example",
            "https://u:p@explorer.example",
            "https://explorer.example/?a",
            "https://explorer.exämple",
        ] {
            assert!(parse_explorer_base(bad).is_err(), "{bad:?}");
        }
        assert_eq!(explorer().as_str(), "https://explorer.example/app");
    }
}
