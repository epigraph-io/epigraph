//! The Atlas Sources and Timeline views (phases P3b and P3c):
//! `/bff/atlas/sources` and `/bff/atlas/timeline`, against a wiremock
//! upstream shaped like the kernel's `GET /sources/overview` and
//! `GET /claims?theme_id=&include_links=true` bodies. Every request test
//! checks the viewer's own bearer reached upstream.

mod common;

use std::collections::BTreeMap;

use axum::http::StatusCode;
use common::{spawn, TestApp, TestResponse};
use epigraph_explorer::bff::atlas_sources::{SOURCES_NARROW, SOURCES_SLOW, SOURCES_UNSUPPORTED};
use epigraph_explorer::bff::atlas_timeline::{MAP_VIEWS_UNSUPPORTED, TIMELINE_UNSUPPORTED};
use serde_json::{json, Value};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, Request, ResponseTemplate};

const T: &str = "2c9a5a4e-5f43-4c4b-9a52-3f0d1e2c7a10";
const PAPER: &str = "5b9a5a4e-5f43-4c4b-9a52-3f0d1e2c7a10";
const AGENT: &str = "1b9a5a4e-5f43-4c4b-9a52-3f0d1e2c7a10";
const AUTHOR: &str = "1b9a5a4e-5f43-4c4b-9a52-3f0d1e2c7a11";

const C1: &str = "0b9a5a4e-5f43-4c4b-9a52-3f0d1e2c7a11";
const C2: &str = "0b9a5a4e-5f43-4c4b-9a52-3f0d1e2c7a12";
const C3: &str = "0b9a5a4e-5f43-4c4b-9a52-3f0d1e2c7a13";
/// A claim that is not on the page.
const OFF: &str = "0b9a5a4e-5f43-4c4b-9a52-3f0d1e2c7a99";
const E1: &str = "7a9a5a4e-5f43-4c4b-9a52-3f0d1e2c7a10";
const E2: &str = "7a9a5a4e-5f43-4c4b-9a52-3f0d1e2c7a11";
const E3: &str = "7a9a5a4e-5f43-4c4b-9a52-3f0d1e2c7a12";
const E4: &str = "7a9a5a4e-5f43-4c4b-9a52-3f0d1e2c7a13";

const SOURCES: &str = "/api/v1/sources/overview";
const CLAIMS: &str = "/api/v1/claims";
const OVERVIEW: &str = "/api/v1/graph/themes/overview";

// ---- helpers ----------------------------------------------------------------------

fn ok(body: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(body)
}

async fn requests(app: &TestApp, p: &str) -> Vec<Request> {
    app.upstream
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.url.path() == p)
        .collect()
}

fn query_of(r: &Request) -> BTreeMap<String, String> {
    r.url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

fn assert_private(res: &TestResponse, what: &str) {
    assert_eq!(
        res.header("cache-control"),
        Some("private, no-store"),
        "{what}: per-viewer JSON must not be stored"
    );
    assert!(res.header("etag").is_none(), "{what}: no ETag");
}

fn walk_keys(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                out.push(k.clone());
                walk_keys(x, out);
            }
        }
        Value::Array(a) => a.iter().for_each(|x| walk_keys(x, out)),
        _ => {}
    }
}

fn assert_no_belief_keys(v: &Value) {
    let mut keys = Vec::new();
    walk_keys(v, &mut keys);
    for k in keys {
        assert!(
            !common::atlas_contract::BELIEF_KEYS.contains(&k.as_str()),
            "a body carries `{k}`"
        );
    }
}

async fn mount_dir(app: &TestApp) {
    Mock::given(method("GET"))
        .and(path(OVERVIEW))
        .respond_with(ok(json!({"themes": [
            {"id": T, "label": "Theme one", "claim_count": 42}
        ]})))
        .mount(&app.upstream)
        .await;
}

fn sources_body() -> Value {
    json!({
        "sources": [
            {"kind": "paper", "id": PAPER, "doi": " 10.1234/abc ", "title": "A\n  paper",
             "authors": [{"id": AUTHOR, "display_name": "Ada  Lovelace", "pending_countersign": true}],
             "authors_truncated": false, "claim_count": 12},
            {"kind": "paper", "id": AUTHOR, "doi": "not a doi", "title": null,
             "authors": [], "authors_truncated": true, "claim_count": 3},
            {"kind": "agent", "id": AGENT, "display_name": null, "claim_count": 4},
            {"kind": "web", "domain": "Example.org", "claim_count": 2},
            {"kind": "web", "domain": "javascript:alert(1)", "claim_count": 1},
            {"kind": "dataset", "id": PAPER, "claim_count": 9}
        ],
        "next_cursor": "so1.web.2.6578616d706c652e6f7267"
    })
}

// ---- /bff/atlas/sources -----------------------------------------------------------

#[tokio::test]
async fn sources_pass_each_kind_through_with_the_viewer_bearer() {
    let app = spawn().await;
    Mock::given(method("GET"))
        .and(path(SOURCES))
        .and(header("authorization", "Bearer tok"))
        .respond_with(ok(sources_body()))
        .mount(&app.upstream)
        .await;
    mount_dir(&app).await;
    let sid = app.sign_in("tok");

    let res = app
        .get_as(
            &format!("/explorer/bff/atlas/sources?theme_id={T}&kind=Paper&after=so1.paper.3.ab&limit=999"),
            &sid,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert_private(&res, "sources");
    let q = query_of(&requests(&app, SOURCES).await[0]);
    assert_eq!(q.get("theme_id").map(String::as_str), Some(T));
    assert_eq!(q.get("kind").map(String::as_str), Some("paper"));
    assert_eq!(q.get("after").map(String::as_str), Some("so1.paper.3.ab"));
    assert_eq!(q.get("limit").map(String::as_str), Some("200"), "clamped");
    assert_eq!(q.get("include_people").map(String::as_str), Some("true"));

    let v = res.json();
    assert_no_belief_keys(&v);
    assert_eq!(v["theme"], json!({"id": T, "label": "Theme one"}));
    assert_eq!(v["kind"], "paper");
    assert_eq!(v["next"], "so1.web.2.6578616d706c652e6f7267");
    let s = v["sources"].as_array().unwrap();
    // The unknown kind and the domain that is not a host name are dropped.
    assert_eq!(s.len(), 4, "{v}");
    assert_eq!(
        s[0],
        json!({"kind": "paper", "id": PAPER, "doi": "10.1234/abc",
               "doi_href": "https://doi.org/10.1234/abc", "title": "A paper",
               "authors": [{"id": AUTHOR, "name": "Ada Lovelace", "pending_countersign": true}],
               "authors_truncated": false, "claim_count": 12})
    );
    assert_eq!(s[1]["doi_href"], Value::Null, "only a real DOI is linked");
    assert_eq!(s[1]["authors_truncated"], true);
    assert_eq!(
        s[2],
        json!({"kind": "agent", "id": AGENT, "name": null,
               "href": format!("/explorer/agent/{AGENT}"), "claim_count": 4})
    );
    assert_eq!(
        s[3],
        json!({"kind": "web", "domain": "example.org", "claim_count": 2})
    );
    for r in app.upstream.received_requests().await.unwrap() {
        assert_eq!(r.headers.get("authorization").unwrap(), "Bearer tok");
    }
}

#[tokio::test]
async fn sources_without_a_theme_ask_the_whole_corpus_and_no_directory() {
    let app = spawn().await;
    Mock::given(method("GET"))
        .and(path(SOURCES))
        .respond_with(ok(json!({"sources": [], "next_cursor": null})))
        .mount(&app.upstream)
        .await;
    let sid = app.sign_in("tok");
    let res = app.get_as("/explorer/bff/atlas/sources", &sid).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    let q = query_of(&requests(&app, SOURCES).await[0]);
    assert_eq!(
        q,
        BTreeMap::from([("limit".to_string(), "50".to_string())]),
        "default page, nothing else"
    );
    assert!(requests(&app, OVERVIEW).await.is_empty());
    assert_eq!(
        res.json(),
        json!({"theme": null, "kind": null, "sources": [], "next": null})
    );
}

#[tokio::test]
async fn sources_cap_a_page_at_two_hundred_items() {
    let app = spawn().await;
    let many: Vec<Value> = (0..250)
        .map(|i| json!({"kind": "web", "domain": format!("d{i}.example.org"), "claim_count": 1}))
        .collect();
    Mock::given(method("GET"))
        .and(path(SOURCES))
        .respond_with(ok(json!({"sources": many, "next_cursor": null})))
        .mount(&app.upstream)
        .await;
    let sid = app.sign_in("tok");
    let res = app.get_as("/explorer/bff/atlas/sources", &sid).await;
    assert_eq!(res.json()["sources"].as_array().unwrap().len(), 200);
}

#[tokio::test]
async fn sources_reject_bad_params_before_any_upstream_call() {
    let app = spawn().await;
    let sid = app.sign_in("tok");
    for q in ["theme_id=nope", "kind=dataset", "after=a%20b", "limit=many"] {
        let res = app
            .get_as(&format!("/explorer/bff/atlas/sources?{q}"), &sid)
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{q}");
    }
    assert!(app.upstream.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn sources_degrade_without_the_route_or_on_a_timed_out_page() {
    let sid_for = |app: &TestApp| app.sign_in("tok");

    // An API from before the overview: no route.
    let app = spawn().await;
    let res = app
        .get_as("/explorer/bff/atlas/sources", &sid_for(&app))
        .await;
    assert_eq!(res.status, StatusCode::SERVICE_UNAVAILABLE, "{}", res.body);
    assert_eq!(res.json()["message"], SOURCES_UNSUPPORTED);

    // The API timed a corpus-wide page out.
    let app = spawn().await;
    Mock::given(method("GET"))
        .and(path(SOURCES))
        .respond_with(ResponseTemplate::new(503).set_body_json(json!({
            "error": "ServiceUnavailable", "message": "narrow the read with theme_id"
        })))
        .mount(&app.upstream)
        .await;
    let res = app
        .get_as("/explorer/bff/atlas/sources", &sid_for(&app))
        .await;
    assert_eq!(res.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(res.json()["message"], SOURCES_NARROW);

    // A cursor the API no longer takes is a stale link, not a bad gateway.
    let app = spawn().await;
    Mock::given(method("GET"))
        .and(path(SOURCES))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "ValidationError", "message": "after: not a valid cursor"
        })))
        .mount(&app.upstream)
        .await;
    let res = app
        .get_as(
            "/explorer/bff/atlas/sources?after=so1.paper.1.00",
            &sid_for(&app),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert!(res.json()["message"]
        .as_str()
        .unwrap()
        .contains("no longer valid"));
}

#[tokio::test]
async fn the_view_routes_require_sign_in() {
    let app = spawn().await;
    let timeline = format!("/explorer/bff/atlas/timeline?theme_id={T}");
    let lanes = format!("/explorer/bff/atlas/timeline/sources?ids={C1}");
    for uri in [
        "/explorer/bff/atlas/sources",
        "/bff/atlas/sources",
        timeline.as_str(),
        &timeline["/explorer".len()..],
        lanes.as_str(),
        &lanes["/explorer".len()..],
    ] {
        let res = app.get(uri).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{uri}");
    }
    assert!(app.upstream.received_requests().await.unwrap().is_empty());
}

// ---- /bff/atlas/timeline ----------------------------------------------------------

fn page_claim(id: &str, content: &str, truth: Value, at: &str) -> Value {
    json!({"id": id, "content": content, "statement": content, "truth_value": truth,
           "agent_id": AGENT, "is_current": true, "created_at": at, "updated_at": at})
}

fn page_link(id: &str, rel: &str, src: &str, tgt: &str) -> Value {
    json!({"id": id, "source_id": src, "target_id": tgt, "relationship": rel})
}

fn timeline_body() -> Value {
    json!({
        "claims": [
            page_claim(C1, "First  claim", json!(0.25), "2026-01-01T00:00:00Z"),
            page_claim(C2, "", json!(0.5), "2026-02-01T00:00:00Z"),
            page_claim(C3, "Third", json!(0.75), "2026-03-01T00:00:00Z"),
            page_claim(C1, "First again", json!(0.25), "2026-01-01T00:00:00Z")
        ],
        "total": 3, "limit": 100, "offset": 0,
        "next_cursor": "k1.1772323200000000.0b9a5a4e5f434c4b9a523f0d1e2c7a13",
        "links": [
            page_link(E1, "supports", C1, C3),
            page_link(E2, "CONTRADICTS", C2, C3),
            page_link(E3, "cites", C3, OFF),
            page_link(E4, "<b>odd</b>", C1, C2)
        ],
        "links_truncated": false
    })
}

async fn mount_claims(app: &TestApp, body: Value) {
    Mock::given(method("GET"))
        .and(path(CLAIMS))
        .and(header("authorization", "Bearer tok"))
        .respond_with(ok(body))
        .mount(&app.upstream)
        .await;
}

#[tokio::test]
async fn timeline_reads_one_theme_in_filing_order_with_the_links_among_the_page() {
    let app = spawn().await;
    mount_claims(&app, timeline_body()).await;
    mount_dir(&app).await;
    let sid = app.sign_in("tok");

    let res = app
        .get_as(
            &format!(
                "/explorer/bff/atlas/timeline?theme_id={T}&from=2026-01-01&to=2026-06-01T12:00:00%2B02:00&after=k1.1.00&limit=500"
            ),
            &sid,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert_private(&res, "timeline");
    let q = query_of(&requests(&app, CLAIMS).await[0]);
    let want: BTreeMap<String, String> = [
        ("theme_id", T),
        ("created_after", "2026-01-01T00:00:00Z"),
        ("created_before", "2026-06-01T10:00:00Z"),
        ("sort_by", "created_at"),
        ("sort_order", "asc"),
        ("is_current", "true"),
        ("include_links", "true"),
        ("links_across_pages", "true"),
        ("after", "k1.1.00"),
        ("limit", "100"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    assert_eq!(q, want);

    let v = res.json();
    assert_no_belief_keys(&v);
    assert_eq!(v["theme"], json!({"id": T, "label": "Theme one"}));
    assert_eq!(v["from"], "2026-01-01T00:00:00Z");
    assert_eq!(v["to"], "2026-06-01T10:00:00Z");
    assert_eq!(
        v["next"],
        "k1.1772323200000000.0b9a5a4e5f434c4b9a523f0d1e2c7a13"
    );
    let claims = v["claims"].as_array().unwrap();
    assert_eq!(claims.len(), 3, "each claim once: {v}");
    assert_eq!(
        claims[0],
        json!({"id": C1, "key": format!("c-{}", C1.replace('-', "")), "label": "First claim",
               "truth_value": 0.25, "created_at": "2026-01-01T00:00:00Z",
               "href": format!("/explorer/claim/{C1}")})
    );
    assert_eq!(claims[1]["label"], C2, "an empty text shows the id");
    // Only links with both ends on the page and a plain relationship name.
    assert_eq!(
        v["links"],
        json!([
            {"id": E1, "source_id": C1, "target_id": C3, "relationship": "supports"},
            {"id": E2, "source_id": C2, "target_id": C3, "relationship": "contradicts"}
        ])
    );
    assert_eq!(v["links_truncated"], false);
    assert_eq!(
        v["links_across_pages"], false,
        "the API did not say its links cross pages"
    );
}

#[tokio::test]
async fn timeline_caps_links_and_passes_the_api_truncation_on() {
    let app = spawn().await;
    let links: Vec<Value> = (0..250u128)
        .map(|i| {
            json!({"id": uuid::Uuid::from_u128(i + 1), "source_id": C1, "target_id": C2,
                   "relationship": "supports"})
        })
        .collect();
    let mut body = timeline_body();
    body["links"] = json!(links);
    mount_claims(&app, body).await;
    mount_dir(&app).await;
    let sid = app.sign_in("tok");
    let v = app
        .get_as(&format!("/explorer/bff/atlas/timeline?theme_id={T}"), &sid)
        .await
        .json();
    assert_eq!(v["links"].as_array().unwrap().len(), 200);
    assert_eq!(v["links_truncated"], true);

    let app = spawn().await;
    let mut body = timeline_body();
    body["links_truncated"] = json!(true);
    mount_claims(&app, body).await;
    mount_dir(&app).await;
    let sid = app.sign_in("tok");
    let v = app
        .get_as(&format!("/explorer/bff/atlas/timeline?theme_id={T}"), &sid)
        .await
        .json();
    assert_eq!(v["links"].as_array().unwrap().len(), 2);
    assert_eq!(v["links_truncated"], true, "the API's own cut is passed on");
}

#[tokio::test]
async fn timeline_rejects_bad_params_before_any_upstream_call() {
    let app = spawn().await;
    let sid = app.sign_in("tok");
    for q in [
        String::new(),
        "theme_id=nope".to_string(),
        format!("theme_id={T}&from=yesterday"),
        format!("theme_id={T}&to=2026-13-01"),
        format!("theme_id={T}&from=2026-02-01&to=2026-01-01"),
        format!("theme_id={T}&from=2026-02-01&to=2026-02-01"),
        format!("theme_id={T}&after=a%20b"),
        format!("theme_id={T}&limit=lots"),
    ] {
        let res = app
            .get_as(&format!("/explorer/bff/atlas/timeline?{q}"), &sid)
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{q}: {}", res.body);
    }
    assert!(app.upstream.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn timeline_never_draws_an_unfiltered_page_as_the_theme() {
    // An API that dropped the filters answers a plain page without links.
    let app = spawn().await;
    mount_claims(
        &app,
        json!({"claims": [page_claim(C1, "Global", json!(0.5), "2026-01-01T00:00:00Z")],
               "total": 1, "limit": 100, "offset": 0}),
    )
    .await;
    mount_dir(&app).await;
    let sid = app.sign_in("tok");
    let res = app
        .get_as(&format!("/explorer/bff/atlas/timeline?theme_id={T}"), &sid)
        .await;
    assert_eq!(res.status, StatusCode::SERVICE_UNAVAILABLE, "{}", res.body);
    assert_eq!(res.json()["message"], TIMELINE_UNSUPPORTED);
    assert!(!res.body.contains("Global"));

    // One that refuses the theme filter.
    let app = spawn().await;
    Mock::given(method("GET"))
        .and(path(CLAIMS))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "ValidationError", "message": "theme_id is not supported here"
        })))
        .mount(&app.upstream)
        .await;
    mount_dir(&app).await;
    let sid = app.sign_in("tok");
    let res = app
        .get_as(&format!("/explorer/bff/atlas/timeline?theme_id={T}"), &sid)
        .await;
    assert_eq!(res.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(res.json()["message"], TIMELINE_UNSUPPORTED);
    // With a cursor, the same 400 is a stale link.
    let res = app
        .get_as(
            &format!("/explorer/bff/atlas/timeline?theme_id={T}&after=k1.1.00"),
            &sid,
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert!(res.json()["message"]
        .as_str()
        .unwrap()
        .contains("no longer valid"));
}

#[tokio::test]
async fn timeline_keeps_links_to_an_earlier_page_only_when_the_api_says_so() {
    for (said, want) in [
        (Some(true), vec![E1, E2, E3]),
        (Some(false), vec![E1, E2]),
        (None, vec![E1, E2]),
    ] {
        let app = spawn().await;
        let mut body = timeline_body();
        // A link with neither end on the page is never kept.
        body["links"]
            .as_array_mut()
            .unwrap()
            .push(page_link(HUMAN, "supports", OFF, AGENT));
        if let Some(said) = said {
            body["links_across_pages"] = json!(said);
        }
        mount_claims(&app, body).await;
        mount_dir(&app).await;
        let sid = app.sign_in("tok");
        let v = app
            .get_as(&format!("/explorer/bff/atlas/timeline?theme_id={T}"), &sid)
            .await
            .json();
        let got: Vec<&str> = v["links"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["id"].as_str().unwrap())
            .collect();
        assert_eq!(got, want, "{said:?}");
        assert_eq!(v["links_across_pages"], said == Some(true));
    }
}

// ---- the two views on a picked map ------------------------------------------------

const GROUP: &str = "3c9a5a4e-5f43-4c4b-9a52-3f0d1e2c7a10";

/// `(page map key, kernel path segment)` of a team's map and the public one.
fn maps() -> [(String, &'static str); 2] {
    [
        (format!("team-{}", GROUP.replace('-', "")), GROUP),
        ("public".to_string(), "public"),
    ]
}

fn map_path(segment: &str, view: &str) -> String {
    format!("/api/v1/atlas/maps/{segment}/themes/{T}/{view}")
}

async fn mount_map(app: &TestApp, segment: &str, view: &str, res: ResponseTemplate) {
    Mock::given(method("GET"))
        .and(path(map_path(segment, view)))
        .and(header("authorization", "Bearer tok"))
        .respond_with(res)
        .mount(&app.upstream)
        .await;
}

#[tokio::test]
async fn a_picked_map_is_read_through_its_own_routes_and_nothing_else() {
    for (key, segment) in maps() {
        let app = spawn().await;
        // As the kernel answers: the route's links always cross pages.
        mount_map(&app, segment, "claims", ok(timeline_body())).await;
        let agent = json!({"kind": "agent", "id": AGENT, "display_name": "Bot", "claim_count": 2,
                           "people": [{"id": HUMAN, "display_name": " Hal "},
                                      {"id": AUTHOR, "display_name": null}],
                           "people_truncated": true});
        mount_map(
            &app,
            segment,
            "sources",
            ok(json!({"sources": [agent], "next_cursor": null})),
        )
        .await;
        let sid = app.sign_in("tok");

        let res = app
            .get_as(
                &format!("/explorer/bff/atlas/timeline?map={key}&theme_id={T}&from=2026-01-01&after=k1.1.00"),
                &sid,
            )
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.body);
        assert_private(&res, "timeline on a map");
        let v = res.json();
        assert_eq!(v["theme"], json!({"id": T, "label": null}));
        assert_eq!(v["claims"].as_array().unwrap().len(), 3);
        assert_eq!(v["links"].as_array().unwrap().len(), 3);
        assert_eq!(v["links_across_pages"], true);
        assert_eq!(
            query_of(&requests(&app, &map_path(segment, "claims")).await[0]),
            BTreeMap::from(
                [
                    ("created_after", "2026-01-01T00:00:00Z"),
                    ("after", "k1.1.00"),
                    ("limit", "100"),
                ]
                .map(|(k, v)| (k.to_string(), v.to_string()))
            )
        );

        let res = app
            .get_as(
                &format!("/explorer/bff/atlas/sources?map={key}&theme_id={T}&kind=agent"),
                &sid,
            )
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.body);
        assert_private(&res, "sources on a map");
        let v = res.json();
        assert_eq!(v["theme"], json!({"id": T, "label": null}));
        assert_eq!(
            v["sources"],
            json!([{"kind": "agent", "id": AGENT, "name": "Bot",
                    "href": format!("/explorer/agent/{AGENT}"), "claim_count": 2,
                    "people": [
                        {"id": HUMAN, "name": "Hal", "href": format!("/explorer/agent/{HUMAN}")},
                        {"id": AUTHOR, "name": null, "href": format!("/explorer/agent/{AUTHOR}")}
                    ],
                    "people_truncated": true}])
        );
        assert_eq!(
            query_of(&requests(&app, &map_path(segment, "sources")).await[0]),
            BTreeMap::from(
                [("kind", "agent"), ("limit", "50")].map(|(k, v)| (k.to_string(), v.to_string()))
            )
        );
        assert_eq!(
            app.upstream.received_requests().await.unwrap().len(),
            2,
            "neither the viewer's own reads nor their theme list are used"
        );
    }
}

/// The API answers without people when their look-up ran out of time: the
/// sources still come through, with the flag, and no flag otherwise.
#[tokio::test]
async fn sources_without_their_people_say_so() {
    for late in [true, false] {
        let app = spawn().await;
        let mut body = json!({
            "sources": [{"kind": "agent", "id": AGENT, "display_name": "Bot", "claim_count": 2}],
            "next_cursor": null
        });
        if late {
            body["people_unavailable"] = json!(true);
        }
        mount_map(&app, "public", "sources", ok(body.clone())).await;
        Mock::given(method("GET"))
            .and(path(SOURCES))
            .respond_with(ok(body))
            .mount(&app.upstream)
            .await;
        mount_dir(&app).await;
        let sid = app.sign_in("tok");
        for q in ["map=public&", ""] {
            let res = app
                .get_as(
                    &format!("/explorer/bff/atlas/sources?{q}theme_id={T}"),
                    &sid,
                )
                .await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.body);
            let v = res.json();
            assert_eq!(v["sources"].as_array().unwrap().len(), 1, "{v}");
            assert!(v["sources"][0].get("people").is_none(), "{v}");
            assert_eq!(
                v.get("people_unavailable"),
                late.then_some(&json!(true)),
                "{q}: {v}"
            );
        }
    }
}

#[tokio::test]
async fn a_map_that_is_not_a_key_or_has_no_theme_is_refused_before_any_read() {
    let app = spawn().await;
    let sid = app.sign_in("tok");
    for view in ["timeline", "sources"] {
        for q in [
            format!("map={GROUP}&theme_id={T}"),
            format!("map=team-{GROUP}&theme_id={T}"),
            format!("map=Public&theme_id={T}"),
            format!("map=..%2Fpublic&theme_id={T}"),
            "map=public".to_string(),
        ] {
            let res = app
                .get_as(&format!("/explorer/bff/atlas/{view}?{q}"), &sid)
                .await;
            assert_eq!(res.status, StatusCode::BAD_REQUEST, "{view} {q}");
        }
    }
    assert!(app.upstream.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_map_read_tells_a_missing_theme_from_an_api_without_the_routes() {
    let refused = |status: u16, body: Value| ResponseTemplate::new(status).set_body_json(body);
    for (view, kernel, slow) in [
        ("timeline", "claims", None),
        ("sources", "sources", Some(SOURCES_SLOW)),
    ] {
        let uri = format!("/explorer/bff/atlas/{view}?map=public&theme_id={T}");
        // No such route.
        let app = spawn().await;
        let res = app.get_as(&uri, &app.sign_in("tok")).await;
        assert_eq!(res.status, StatusCode::SERVICE_UNAVAILABLE, "{view}");
        assert_eq!(res.json()["message"], MAP_VIEWS_UNSUPPORTED);

        // The theme is not on the map.
        let app = spawn().await;
        let missing = json!({"error": "NotFound",
                             "message": format!("atlas_map_theme with ID {T} not found")});
        mount_map(&app, "public", kernel, refused(404, missing)).await;
        let res = app.get_as(&uri, &app.sign_in("tok")).await;
        assert_eq!(res.status, StatusCode::NOT_FOUND, "{view}");
        assert!(res.body.contains("theme on this map"), "{}", res.body);

        // A cursor the API no longer takes.
        let app = spawn().await;
        let stale = json!({"error": "ValidationError", "message": "after"});
        mount_map(&app, "public", kernel, refused(400, stale)).await;
        let res = app
            .get_as(&format!("{uri}&after=k1.1.00"), &app.sign_in("tok"))
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{view}");
        assert!(res.body.contains("no longer valid"), "{}", res.body);

        if let Some(words) = slow {
            let app = spawn().await;
            let late = json!({"error": "ServiceUnavailable", "message": "slow"});
            mount_map(&app, "public", kernel, refused(503, late)).await;
            let res = app.get_as(&uri, &app.sign_in("tok")).await;
            assert_eq!(res.status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(res.json()["message"], words);
        }
    }
}

// ---- /bff/atlas/timeline/sources --------------------------------------------------

const LANES: &str = "/explorer/bff/atlas/timeline/sources";
const HUMAN: &str = "1b9a5a4e-5f43-4c4b-9a52-3f0d1e2c7a12";

async fn mount_claim(app: &TestApp, id: &str, res: ResponseTemplate) {
    Mock::given(method("GET"))
        .and(path(format!("{CLAIMS}/{id}")))
        .and(header("authorization", "Bearer tok"))
        .respond_with(res)
        .mount(&app.upstream)
        .await;
}

fn claim_with(id: &str, authored_by: Value) -> ResponseTemplate {
    let mut c = page_claim(id, "secret text", json!(0.5), "2026-01-01T00:00:00Z");
    c["authored_by"] = authored_by;
    ok(c)
}

fn paper_ref(id: &str, doi: &str, title: &str) -> Value {
    json!({"paper": {"id": id, "doi": doi, "title": title}, "authors": [], "pending_authors": [],
           "added_authors": [], "authors_truncated": false})
}

#[tokio::test]
async fn lane_sources_name_the_creating_document_then_the_person_then_the_agent() {
    let app = spawn().await;
    let agent = json!({"id": AGENT, "display_name": "ingest  bot"});
    mount_claim(
        &app,
        C1,
        claim_with(
            C1,
            json!({"source": "literature", "paper": paper_ref(PAPER, "10.1234/abc", "A\n paper"),
                   "ingested_by": {"agent": agent, "human": null, "prompt_snapshot": null}}),
        ),
    )
    .await;
    // A document that only repeats the claim is not its source.
    mount_claim(
        &app,
        C2,
        claim_with(
            C2,
            json!({"source": "agent", "agent": agent, "human": {"id": HUMAN, "display_name": "Hal"},
                   "corroborated_by": [paper_ref(PAPER, "10.1234/abc", "A paper")]}),
        ),
    )
    .await;
    mount_claim(
        &app,
        C3,
        claim_with(
            C3,
            json!({"source": "agent", "agent": agent, "human": null}),
        ),
    )
    .await;
    mount_claim(
        &app,
        OFF,
        ResponseTemplate::new(404)
            .set_body_json(json!({"error": "NotFound", "message": "Claim not found"})),
    )
    .await;
    let sid = app.sign_in("tok");

    // The unreadable claim comes first: it must not stop the others.
    let res = app
        .get_as(&format!("{LANES}?ids={OFF},{C1},{C2},{C3},{C1}"), &sid)
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert_private(&res, "lane sources");
    let v = res.json();
    assert_no_belief_keys(&v);
    assert!(!res.body.contains("secret text"), "no claim text is sent");
    assert_eq!(
        v["claims"],
        json!([
            {"id": C1, "source": format!("paper:{PAPER}")},
            {"id": C2, "source": format!("person:{HUMAN}")},
            {"id": C3, "source": format!("agent:{AGENT}")}
        ])
    );
    assert_eq!(v["unavailable"], json!([OFF]));
    assert_eq!(
        v["stopped"], false,
        "a claim the viewer cannot read is not a stop"
    );
    assert_eq!(
        v["sources"],
        json!([
            {"key": format!("agent:{AGENT}"), "kind": "agent", "id": AGENT, "name": "ingest bot",
             "doi": null, "doi_href": null, "href": format!("/explorer/agent/{AGENT}")},
            {"key": format!("paper:{PAPER}"), "kind": "paper", "id": PAPER, "name": "A paper",
             "doi": "10.1234/abc", "doi_href": "https://doi.org/10.1234/abc", "href": null},
            {"key": format!("person:{HUMAN}"), "kind": "person", "id": HUMAN, "name": "Hal",
             "doi": null, "doi_href": null, "href": format!("/explorer/agent/{HUMAN}")}
        ])
    );
    assert_eq!(
        requests(&app, &format!("{CLAIMS}/{C1}")).await.len(),
        1,
        "an id asked twice is read once"
    );
}

#[tokio::test]
async fn lane_sources_stop_at_the_first_overload_and_never_guess() {
    let ids: Vec<String> = (1..=9u128)
        .map(|n| uuid::Uuid::from_u128(n).to_string())
        .collect();
    let app = spawn().await;
    for (i, id) in ids.iter().enumerate() {
        let res = match i {
            // No block, and a source this build does not know.
            0 => ok(page_claim(id, "x", json!(0.5), "2026-01-01T00:00:00Z")),
            1 => claim_with(id, json!({"source": "oracle"})),
            4 => ResponseTemplate::new(429)
                .set_body_json(json!({"error": "RateLimited", "message": "slow down"})),
            _ => claim_with(
                id,
                json!({"source": "agent", "agent": {"id": AGENT, "display_name": "A"}}),
            ),
        };
        mount_claim(&app, id, res).await;
    }
    let sid = app.sign_in("tok");
    let v = app
        .get_as(&format!("{LANES}?ids={}", ids.join(",")), &sid)
        .await
        .json();
    let got: Vec<&str> = v["claims"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(got, [&ids[2], &ids[3], &ids[5]]);
    assert_eq!(
        v["unavailable"],
        json!([ids[0], ids[1], ids[4], ids[6], ids[7], ids[8]])
    );
    assert_eq!(v["stopped"], true, "the page must stop asking too");
    for late in &ids[6..] {
        assert!(
            requests(&app, &format!("{CLAIMS}/{late}")).await.is_empty(),
            "no read starts after the API said to slow down"
        );
    }
}

#[tokio::test]
async fn lane_sources_take_one_to_twenty_five_ids() {
    let app = spawn().await;
    let sid = app.sign_in("tok");
    let many: Vec<String> = (1..=26u128)
        .map(|n| uuid::Uuid::from_u128(n).to_string())
        .collect();
    for q in [
        String::new(),
        "ids=".to_string(),
        "ids=nope".to_string(),
        format!("ids={C1},"),
        format!("ids={}", many.join(",")),
    ] {
        let res = app.get_as(&format!("{LANES}?{q}"), &sid).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{q}: {}", res.body);
    }
    assert!(app.upstream.received_requests().await.unwrap().is_empty());
    let res = app
        .get_as(&format!("{LANES}?ids={}", many[..25].join(",")), &sid)
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    let v = res.json();
    assert_eq!(v["unavailable"].as_array().unwrap().len(), 25);
    assert_eq!(v["stopped"], false, "25 unreadable claims are not a stop");
}
