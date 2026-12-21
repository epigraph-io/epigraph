//! `/rulings`, the read-only Rulings Docket (backlog f717ae8c, read views),
//! against a wiremock upstream standing in for the docket read API:
//! `GET /api/v1/rulings/docket`, `GET /api/v1/rulings/docket/{item_id}` and
//! `GET /api/v1/rulings/clusters`.
//!
//! Every upstream body is shaped exactly as the shared docket contract (f)
//! defines it: `DocketItem`, `Ruling` and `Dossier` objects, `next_cursor`
//! null on the last page. All text here is synthetic.

mod common;

use axum::http::StatusCode;
use common::{spawn, TestApp};
use serde_json::{json, Value};
use wiremock::matchers::{any, header, method, path, query_param, query_param_is_missing};
use wiremock::{Mock, ResponseTemplate};

const AUTHOR: &str = "a9e7c1d2-0001-4c4b-9a52-3f0d1e2c7a10";
const OPERATOR: &str = "a9e7c1d2-0002-4c4b-9a52-3f0d1e2c7a10";
const TEAM: &str = "6e6e6e6e-0000-4c4b-9a52-3f0d1e2c7a10";
const ITEM_A: &str = "1a1a1a1a-0000-4c4b-9a52-3f0d1e2c7a10";
const ITEM_B: &str = "1b1b1b1b-0000-4c4b-9a52-3f0d1e2c7a10";
const ITEM_C: &str = "1c1c1c1c-0000-4c4b-9a52-3f0d1e2c7a10";
const DOSSIER_NEW: &str = "d0d0d0d0-0002-4c4b-9a52-3f0d1e2c7a10";
const DOSSIER_OLD: &str = "d0d0d0d0-0001-4c4b-9a52-3f0d1e2c7a10";
const RULING_NEW: &str = "f0f0f0f0-0002-4c4b-9a52-3f0d1e2c7a10";
const RULING_OLD: &str = "f0f0f0f0-0001-4c4b-9a52-3f0d1e2c7a10";
const CURSOR: &str = "c1.1790000000000000.0f1e2d3c4b5a69788796a5b4c3d2e1f0";

const DOCKET: &str = "/api/v1/rulings/docket";
const CLUSTERS: &str = "/api/v1/rulings/clusters";

const HOSTILE: &str = "<script>alert(1)</script>";

fn item_path(id: &str) -> String {
    format!("{DOCKET}/{id}")
}

/// `Dossier` per contract (b)/(f).
fn dossier(item: &str, question: &str, cluster: Option<&str>) -> Value {
    json!({
        "item_id": item,
        "question": question,
        "background": "Synthetic background line one.\nSynthetic background line two.",
        "options": [
            {
                "key": "alpha",
                "label": "Option Alpha",
                "consequence": "Alpha consequence text",
                "effort": "Alpha effort S",
                "follow_up": "Alpha follow-up step"
            },
            {
                "key": "beta",
                "label": "Option Beta",
                "consequence": "Beta consequence text",
                "effort": "Beta effort L",
                "follow_up": "Beta follow-up step"
            }
        ],
        "recommendation": {"option_key": "beta", "rationale": "Synthetic rationale for beta"},
        "cluster": cluster
    })
}

/// `Ruling` per contract (f).
fn ruling(id: &str, item: &str, choice: &str, note: &str, at: &str, current: bool) -> Value {
    json!({
        "claim_id": id,
        "item_id": item,
        "choice": choice,
        "note": note,
        "ruled_at": at,
        "author_agent_id": OPERATOR,
        "owner_group_id": TEAM,
        "created_at": at,
        "is_current": current
    })
}

/// `DocketItem` per contract (f).
#[allow(clippy::too_many_arguments)]
fn docket_item(
    id: &str,
    content: &str,
    labels: &[&str],
    status: &str,
    dossier: Option<(&str, Value)>,
    current_ruling: Option<Value>,
    ruling_count: u64,
) -> Value {
    let (dossier_claim_id, dossier) = match dossier {
        Some((d, v)) => (json!(d), v),
        None => (Value::Null, Value::Null),
    };
    json!({
        "item_id": id,
        "content": content,
        "labels": labels,
        "agent_id": AUTHOR,
        "created_at": "2026-11-30T12:00:00Z",
        "status": status,
        "dossier_claim_id": dossier_claim_id,
        "dossier": dossier,
        "current_ruling": current_ruling.unwrap_or(Value::Null),
        "ruling_count": ruling_count
    })
}

fn open_item_a() -> Value {
    docket_item(
        ITEM_A,
        "Synthetic backlog item A needs a decision",
        &["decision-needed", "backlog"],
        "open",
        Some((DOSSIER_NEW, dossier(ITEM_A, "Which way for item A?", None))),
        None,
        0,
    )
}

fn ruled_item_b() -> Value {
    docket_item(
        ITEM_B,
        "Synthetic conflict item B",
        &["graph_conflict"],
        "ruled",
        None,
        Some(ruling(
            RULING_NEW,
            ITEM_B,
            "keep-left",
            "Synthetic note",
            "2026-12-01T09:30:00Z",
            true,
        )),
        1,
    )
}

/// Fails the test (on `verify`) if anything reaches upstream.
async fn forbid_upstream(app: &TestApp) {
    Mock::given(any())
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .named("no upstream call expected")
        .with_priority(u8::MAX)
        .mount(&app.upstream)
        .await;
}

async fn mount_docket(app: &TestApp, body: Value) {
    Mock::given(method("GET"))
        .and(path(DOCKET))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(&app.upstream)
        .await;
}

// ---- /rulings ------------------------------------------------------------------

#[tokio::test]
async fn every_docket_page_requires_sign_in() {
    let app = spawn().await;
    forbid_upstream(&app).await;
    for (uri, back) in [
        ("/explorer/rulings", "%2Fexplorer%2Frulings"),
        (
            "/explorer/rulings/clusters",
            "%2Fexplorer%2Frulings%2Fclusters",
        ),
    ] {
        let res = app.get(uri).await;
        assert_eq!(res.status, StatusCode::SEE_OTHER, "{uri}");
        assert_eq!(
            res.location(),
            Some(format!("/explorer/auth/login?return_to={back}").as_str())
        );
    }
    let res = app.get(&format!("/explorer/rulings/item/{ITEM_A}")).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER);
    app.upstream.verify().await;
}

/// The default tab is Open: the caller's bearer goes upstream with
/// `status=open`, a page `limit`, and neither `label` nor `after`. Each row
/// shows the item, its status, its dossier question and links to its
/// dossier page; a `next_cursor` becomes an "Older" link.
#[tokio::test]
async fn the_open_tab_lists_docket_items_with_links_to_their_dossiers() {
    let app = spawn().await;
    Mock::given(method("GET"))
        .and(path(DOCKET))
        .and(header("authorization", "Bearer tok-me"))
        .and(query_param("status", "open"))
        .and(query_param("limit", "25"))
        .and(query_param_is_missing("label"))
        .and(query_param_is_missing("after"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [open_item_a()],
            "next_cursor": CURSOR
        })))
        .expect(1)
        .mount(&app.upstream)
        .await;
    let sid = app.sign_in("tok-me");
    let res = app.get_as("/explorer/rulings", &sid).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    let body = &res.body;
    assert!(
        body.contains("Synthetic backlog item A needs a decision"),
        "{body}"
    );
    assert!(body.contains("Which way for item A?"), "{body}");
    assert!(body.contains("status-badge--open"), "{body}");
    assert!(
        body.contains(&format!("href=\"/explorer/rulings/item/{ITEM_A}\"")),
        "{body}"
    );
    assert!(body.contains("decision-needed"), "{body}");
    assert!(
        body.contains(&format!(
            "href=\"/explorer/rulings?status=open&#38;after={CURSOR}\""
        )),
        "an Older link carries the tab and next_cursor: {body}"
    );
    assert!(
        body.contains("href=\"/explorer/rulings?status=open\" aria-current=\"page\""),
        "the Open tab is current: {body}"
    );
    assert!(
        !body.contains(">Newest<"),
        "no Newest link on the first page"
    );
    app.upstream.verify().await;
}

/// The Ruled tab shows each item's current ruling choice and its count.
#[tokio::test]
async fn the_ruled_tab_shows_the_current_ruling() {
    let app = spawn().await;
    Mock::given(method("GET"))
        .and(path(DOCKET))
        .and(query_param("status", "ruled"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [ruled_item_b()],
            "next_cursor": null
        })))
        .expect(1)
        .mount(&app.upstream)
        .await;
    let sid = app.sign_in("tok");
    let res = app.get_as("/explorer/rulings?status=ruled", &sid).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    let body = &res.body;
    assert!(body.contains("status-badge--ruled"), "{body}");
    assert!(body.contains("keep-left"), "{body}");
    assert!(body.contains("2026-12-01 09:30 UTC"), "{body}");
    assert!(body.contains("No dossier"), "{body}");
    assert!(!body.contains("rel=\"next\""), "{body}");
    app.upstream.verify().await;
}

/// The tab and the label filter are forwarded from their allowlists; the
/// tab links keep the label and drop the cursor, the label links keep the
/// tab, and the Older link keeps both.
#[tokio::test]
async fn the_tab_and_label_filter_are_forwarded_and_kept_in_links() {
    let app = spawn().await;
    Mock::given(method("GET"))
        .and(path(DOCKET))
        .and(query_param("status", "moot"))
        .and(query_param("label", "graph_conflict"))
        .and(query_param("after", CURSOR))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [docket_item(ITEM_C, "Synthetic moot item C", &["graph_conflict"], "moot", None,
                Some(ruling(RULING_NEW, ITEM_C, "moot", "", "2026-12-02T00:00:00Z", true)), 1)],
            "next_cursor": "c1.next"
        })))
        .expect(1)
        .mount(&app.upstream)
        .await;
    let sid = app.sign_in("tok");
    let res = app
        .get_as(
            &format!("/explorer/rulings?status=moot&label=graph_conflict&after={CURSOR}"),
            &sid,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    let body = &res.body;
    assert!(body.contains("status-badge--moot"), "{body}");
    assert!(
        body.contains("href=\"/explorer/rulings?status=ruled&#38;label=graph_conflict\""),
        "the Ruled tab keeps the label and drops the cursor: {body}"
    );
    assert!(
        body.contains("href=\"/explorer/rulings?status=moot&#38;label=decision\""),
        "a label link keeps the tab: {body}"
    );
    assert!(
        body.contains("href=\"/explorer/rulings?status=moot\""),
        "the all-labels link keeps the tab: {body}"
    );
    assert!(
        body.contains(
            "href=\"/explorer/rulings?status=moot&#38;label=graph_conflict&#38;after=c1.next\""
        ),
        "{body}"
    );
    assert!(
        body.contains(">Newest</a>"),
        "a paged view offers Newest: {body}"
    );
    app.upstream.verify().await;
}

/// A status or label outside the contract's allowlist is never forwarded:
/// the page falls back to the Open tab with no label filter.
#[tokio::test]
async fn an_unknown_status_or_label_is_not_forwarded() {
    let app = spawn().await;
    Mock::given(method("GET"))
        .and(path(DOCKET))
        .and(query_param("status", "open"))
        .and(query_param_is_missing("label"))
        .and(query_param_is_missing("agent_id"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [], "next_cursor": null
        })))
        .expect(1)
        .mount(&app.upstream)
        .await;
    let sid = app.sign_in("tok");
    let res = app
        .get_as(
            "/explorer/rulings?status=everything&label=x%26agent_id%3Dsomeone",
            &sid,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert!(res.body.contains("No open items"), "{}", res.body);
    app.upstream.verify().await;
}

/// The `all` tab is forwarded as `status=all`.
#[tokio::test]
async fn the_all_tab_is_forwarded() {
    let app = spawn().await;
    Mock::given(method("GET"))
        .and(path(DOCKET))
        .and(query_param("status", "all"))
        .and(query_param("label", "decision"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [open_item_a(), ruled_item_b()], "next_cursor": null
        })))
        .expect(1)
        .mount(&app.upstream)
        .await;
    let sid = app.sign_in("tok");
    let res = app
        .get_as("/explorer/rulings?status=all&label=decision", &sid)
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert!(res.body.contains("status-badge--open"));
    assert!(res.body.contains("status-badge--ruled"));
    app.upstream.verify().await;
}

/// The `resolved` tab is forwarded as `status=resolved`, its rows carry the
/// Resolved badge, and every docket page offers the tab.
#[tokio::test]
async fn the_resolved_tab_is_forwarded_and_badged() {
    let app = spawn().await;
    Mock::given(method("GET"))
        .and(path(DOCKET))
        .and(query_param("status", "resolved"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [docket_item(ITEM_C, "Synthetic resolved item C", &["decision-needed", "resolved"],
                "resolved", None, None, 0)],
            "next_cursor": null
        })))
        .expect(1)
        .mount(&app.upstream)
        .await;
    let sid = app.sign_in("tok");
    let res = app.get_as("/explorer/rulings?status=resolved", &sid).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    let body = &res.body;
    assert!(body.contains("status-badge--resolved"), "{body}");
    assert!(body.contains(">Resolved</span>"), "{body}");
    assert!(
        body.contains("href=\"/explorer/rulings?status=resolved\""),
        "the Resolved tab: {body}"
    );
    app.upstream.verify().await;
}

/// A cursor with whitespace or control characters, or an oversized one, is
/// not forwarded; the page starts from the newest item.
#[tokio::test]
async fn a_malformed_cursor_is_not_forwarded() {
    for bad in ["a%20b", "a%0Ab", &"a".repeat(300)] {
        let app = spawn().await;
        Mock::given(method("GET"))
            .and(path(DOCKET))
            .and(query_param_is_missing("after"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "items": [], "next_cursor": null
            })))
            .expect(1)
            .mount(&app.upstream)
            .await;
        let sid = app.sign_in("tok");
        let res = app
            .get_as(&format!("/explorer/rulings?after={bad}"), &sid)
            .await;
        assert_eq!(res.status, StatusCode::OK, "{bad}: {}", res.body);
        app.upstream.verify().await;
    }
}

/// An API without the docket routes (a 404 with no JSON body, as an
/// unmatched route answers) degrades the list to a notice that says so;
/// any other failure degrades it to the generic notice, and upstream's own
/// error text is never shown.
#[tokio::test]
async fn the_docket_degrades_when_the_api_is_missing_or_failing() {
    let app = spawn().await;
    Mock::given(method("GET"))
        .and(path(DOCKET))
        .respond_with(ResponseTemplate::new(404))
        .mount(&app.upstream)
        .await;
    let sid = app.sign_in("tok");
    let res = app.get_as("/explorer/rulings", &sid).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert!(res.body.contains("section-unavailable"), "{}", res.body);
    assert!(
        res.body.contains("does not serve the rulings docket yet"),
        "{}",
        res.body
    );

    let app = spawn().await;
    Mock::given(method("GET"))
        .and(path(DOCKET))
        .respond_with(ResponseTemplate::new(500).set_body_json(json!({
            "error": "InternalError", "message": "boom"
        })))
        .mount(&app.upstream)
        .await;
    let sid = app.sign_in("tok");
    let res = app.get_as("/explorer/rulings", &sid).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert!(res.body.contains("section-unavailable"), "{}", res.body);
    assert!(!res.body.contains("boom"));
}

/// On a server without a rulings team configured the docket stays
/// read-only: no Rule link, no form other than sign-out, and the page says
/// recording is not enabled here. (The step-up ruling form is pinned in
/// `tests/rulings_write.rs`.)
#[tokio::test]
async fn the_docket_pages_offer_no_write_form() {
    let app = spawn().await;
    mount_docket(&app, json!({"items": [open_item_a()], "next_cursor": null})).await;
    Mock::given(method("GET"))
        .and(path(item_path(ITEM_A)))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "item": open_item_a(), "rulings": [], "dossiers": []
        })))
        .mount(&app.upstream)
        .await;
    let sid = app.sign_in("tok");
    for uri in [
        "/explorer/rulings".to_string(),
        format!("/explorer/rulings/item/{ITEM_A}"),
    ] {
        let res = app.get_as(&uri, &sid).await;
        assert_eq!(res.status, StatusCode::OK, "{uri}: {}", res.body);
        assert_eq!(
            res.body.matches("<form").count(),
            2,
            "only the header search and sign-out forms: {}",
            res.body
        );
        assert_eq!(res.body.matches("method=\"post\"").count(), 1, "{uri}");
        assert!(
            res.body
                .contains("Recording a ruling from the Explorer is not enabled on this server"),
            "{uri}: {}",
            res.body
        );
        assert!(!res.body.contains("/rule\""), "no Rule link: {}", res.body);
    }
}

/// Signed-in pages link to the docket from the header.
#[tokio::test]
async fn the_header_links_a_signed_in_viewer_to_the_docket() {
    let app = spawn().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/recall-events"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [], "next_cursor": null
        })))
        .mount(&app.upstream)
        .await;
    let sid = app.sign_in("tok");
    let res = app.get_as("/explorer/recalls", &sid).await;
    assert!(
        res.body.contains("href=\"/explorer/rulings\">Rulings</a>"),
        "{}",
        res.body
    );
}

// ---- /rulings/item/{id} --------------------------------------------------------

fn full_item_detail() -> Value {
    let current = ruling(
        RULING_NEW,
        ITEM_A,
        "beta",
        "Synthetic current note",
        "2026-12-03T10:00:00Z",
        true,
    );
    let older = ruling(
        RULING_OLD,
        ITEM_A,
        "alpha",
        "Synthetic superseded note",
        "2026-12-01T08:00:00Z",
        false,
    );
    let item = docket_item(
        ITEM_A,
        "Synthetic backlog item A needs a decision",
        &["decision"],
        "ruled",
        Some((
            DOSSIER_NEW,
            dossier(ITEM_A, "Which way for item A?", Some("cluster-one")),
        )),
        Some(current.clone()),
        2,
    );
    let mut old_dossier = dossier(ITEM_A, "Earlier phrasing of the question", None);
    old_dossier["recommendation"] = Value::Null;
    json!({
        "item": item,
        "rulings": [current, older],
        "dossiers": [
            {"claim_id": DOSSIER_NEW, "created_at": "2026-12-02T00:00:00Z",
             "dossier": dossier(ITEM_A, "Which way for item A?", Some("cluster-one"))},
            {"claim_id": DOSSIER_OLD, "created_at": "2026-11-30T00:00:00Z",
             "dossier": old_dossier}
        ]
    })
}

/// The dossier page reads `GET /rulings/docket/{id}` once and shows the
/// question, background, options with consequence / effort / follow-up, the
/// recommendation (by its option's label), the current ruling, the full
/// ruling history in upstream order, and the older dossiers.
#[tokio::test]
async fn the_item_page_shows_the_dossier_and_every_ruling() {
    let app = spawn().await;
    Mock::given(method("GET"))
        .and(path(item_path(ITEM_A)))
        .and(header("authorization", "Bearer tok-me"))
        .respond_with(ResponseTemplate::new(200).set_body_json(full_item_detail()))
        .expect(1)
        .mount(&app.upstream)
        .await;
    let sid = app.sign_in("tok-me");
    let res = app
        .get_as(&format!("/explorer/rulings/item/{ITEM_A}"), &sid)
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    let body = &res.body;
    // The item and a link to its claim page.
    assert!(body.contains("Synthetic backlog item A needs a decision"));
    assert!(
        body.contains(&format!("href=\"/explorer/claim/{ITEM_A}\"")),
        "{body}"
    );
    assert!(body.contains("status-badge--ruled"), "{body}");
    // The dossier.
    assert!(body.contains("Which way for item A?"), "{body}");
    assert!(body.contains("Synthetic background line one."), "{body}");
    assert!(body.contains("dossier__background"), "{body}");
    for cell in [
        "Option Alpha",
        "Alpha consequence text",
        "Alpha effort S",
        "Alpha follow-up step",
        "Option Beta",
        "Beta consequence text",
        "Beta effort L",
        "Beta follow-up step",
    ] {
        assert!(body.contains(cell), "missing {cell}: {body}");
    }
    assert!(body.contains("Synthetic rationale for beta"), "{body}");
    assert!(
        body.contains("Recommended: <strong>Option Beta</strong>"),
        "the recommendation names its option by label: {body}"
    );
    assert!(
        body.contains("class=\"option option--recommended\""),
        "the recommended option's row is marked: {body}"
    );
    assert!(body.contains("cluster-one"), "{body}");
    // The current ruling, then the history in upstream order.
    assert!(body.contains("Synthetic current note"), "{body}");
    assert!(body.contains("Synthetic superseded note"), "{body}");
    let cur = body.find("Synthetic current note").unwrap();
    let old = body.find("Synthetic superseded note").unwrap();
    assert!(cur < old, "newest ruling first");
    assert!(
        body.contains(&format!("href=\"/explorer/claim/{RULING_NEW}\"")),
        "{body}"
    );
    assert!(
        body.contains(&format!("href=\"/explorer/claim/{RULING_OLD}\"")),
        "{body}"
    );
    assert!(
        body.contains(&format!("href=\"/explorer/agent/{OPERATOR}\"")),
        "a ruling names its author: {body}"
    );
    assert_eq!(
        body.matches("ruling--current").count(),
        2,
        "the current ruling block and its history row are marked current: {body}"
    );
    assert!(body.contains("2 rulings"), "{body}");
    // Dossier history: the older dossier only; the current one is not
    // repeated there.
    assert!(body.contains("Earlier phrasing of the question"), "{body}");
    assert_eq!(
        body.matches(&format!("href=\"/explorer/claim/{DOSSIER_NEW}\""))
            .count(),
        1,
        "the current dossier is linked once, not again as history: {body}"
    );
    assert!(
        body.contains(&format!("href=\"/explorer/claim/{DOSSIER_OLD}\"")),
        "{body}"
    );
    assert!(
        body.contains("2026-11-30 00:00 UTC"),
        "the older dossier's date: {body}"
    );
    assert!(
        body.contains("href=\"/explorer/rulings/clusters?status=all\""),
        "{body}"
    );
    app.upstream.verify().await;
}

/// An open item with no dossier and no rulings says so in each section.
#[tokio::test]
async fn an_item_without_a_dossier_or_rulings_says_so() {
    let app = spawn().await;
    let item = docket_item(
        ITEM_B,
        "Synthetic bare item",
        &["decision"],
        "open",
        None,
        None,
        0,
    );
    Mock::given(method("GET"))
        .and(path(item_path(ITEM_B)))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "item": item, "rulings": [], "dossiers": []
        })))
        .mount(&app.upstream)
        .await;
    let sid = app.sign_in("tok");
    let res = app
        .get_as(&format!("/explorer/rulings/item/{ITEM_B}"), &sid)
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    let body = &res.body;
    assert!(body.contains("Synthetic bare item"));
    assert!(body.contains("status-badge--open"));
    assert!(body.contains("No dossier is recorded"), "{body}");
    assert!(body.contains("Not ruled yet."), "{body}");
    assert!(!body.contains("Dossier history"), "{body}");
}

/// When the item does not carry its dossier or current ruling inline, the
/// page falls back to the newest listed dossier (shown in full, not as
/// history) and to the ruling marked `is_current`.
#[tokio::test]
async fn an_item_without_inline_dossier_or_ruling_uses_the_listed_ones() {
    let app = spawn().await;
    let mut detail = full_item_detail();
    detail["item"]["dossier"] = Value::Null;
    detail["item"]["dossier_claim_id"] = Value::Null;
    detail["item"]["current_ruling"] = Value::Null;
    Mock::given(method("GET"))
        .and(path(item_path(ITEM_A)))
        .respond_with(ResponseTemplate::new(200).set_body_json(detail))
        .mount(&app.upstream)
        .await;
    let sid = app.sign_in("tok");
    let res = app
        .get_as(&format!("/explorer/rulings/item/{ITEM_A}"), &sid)
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    let body = &res.body;
    // The newest listed dossier is THE dossier: its full option table and
    // background render (history rows carry neither).
    assert!(!body.contains("No dossier is recorded"), "{body}");
    assert!(body.contains("dossier__background"), "{body}");
    assert!(body.contains("Alpha consequence text"), "{body}");
    assert_eq!(
        body.matches(&format!("href=\"/explorer/claim/{DOSSIER_NEW}\""))
            .count(),
        1,
        "the newest dossier is not repeated as history: {body}"
    );
    assert!(
        body.contains(&format!("href=\"/explorer/claim/{DOSSIER_OLD}\"")),
        "{body}"
    );
    // The ruling marked is_current is the current ruling.
    assert!(!body.contains("Not ruled yet."), "{body}");
    assert_eq!(
        body.matches("ruling--current").count(),
        2,
        "the current ruling block and its history row are marked current: {body}"
    );
}

/// A 404 says one neutral sentence: it does not tell "not a docket item",
/// "you cannot read it" and "this API has no docket" apart.
#[tokio::test]
async fn an_unreadable_item_is_one_neutral_notice() {
    for body in [
        ResponseTemplate::new(404),
        ResponseTemplate::new(404).set_body_json(json!({
            "error": "NotFound", "message": "Docket item secret-detail not found"
        })),
    ] {
        let app = spawn().await;
        Mock::given(method("GET"))
            .and(path(item_path(ITEM_C)))
            .respond_with(body)
            .mount(&app.upstream)
            .await;
        let sid = app.sign_in("tok");
        let res = app
            .get_as(&format!("/explorer/rulings/item/{ITEM_C}"), &sid)
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.body);
        assert!(res.body.contains("section-unavailable"), "{}", res.body);
        assert!(
            res.body.contains(
                "Nothing to show: this is not a docket item you can read, or this EpiGraph API does not serve the rulings docket yet."
            ),
            "{}",
            res.body
        );
        assert!(!res.body.contains("secret-detail"));
    }
}

/// A malformed item id is a 404 page and never reaches upstream.
#[tokio::test]
async fn a_malformed_item_id_is_a_404_without_an_upstream_call() {
    let app = spawn().await;
    forbid_upstream(&app).await;
    let sid = app.sign_in("tok");
    let res = app.get_as("/explorer/rulings/item/not-a-uuid", &sid).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.body);
    assert!(
        !res.body.contains("could not find that page"),
        "{}",
        res.body
    );
    app.upstream.verify().await;
}

/// Hostile text anywhere in a dossier or a ruling is escaped.
#[tokio::test]
async fn dossier_and_ruling_text_is_escaped() {
    let app = spawn().await;
    let mut d = dossier(ITEM_A, HOSTILE, Some(HOSTILE));
    d["background"] = json!(HOSTILE);
    d["options"][0]["label"] = json!(HOSTILE);
    d["options"][0]["consequence"] = json!(HOSTILE);
    d["options"][0]["effort"] = json!(HOSTILE);
    d["options"][0]["follow_up"] = json!(HOSTILE);
    d["recommendation"]["rationale"] = json!(HOSTILE);
    let r = ruling(
        RULING_NEW,
        ITEM_A,
        HOSTILE,
        HOSTILE,
        "2026-12-01T00:00:00Z",
        true,
    );
    let item = docket_item(
        ITEM_A,
        HOSTILE,
        &[HOSTILE],
        "ruled",
        Some((DOSSIER_NEW, d.clone())),
        Some(r.clone()),
        1,
    );
    Mock::given(method("GET"))
        .and(path(item_path(ITEM_A)))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "item": item.clone(), "rulings": [r],
            "dossiers": [{"claim_id": DOSSIER_NEW, "created_at": "2026-12-01T00:00:00Z", "dossier": d}]
        })))
        .mount(&app.upstream)
        .await;
    mount_docket(&app, json!({"items": [item.clone()], "next_cursor": null})).await;
    Mock::given(method("GET"))
        .and(path(CLUSTERS))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "clusters": [{"cluster": HOSTILE, "items": [item]}]
        })))
        .mount(&app.upstream)
        .await;
    let sid = app.sign_in("tok");
    for uri in [
        format!("/explorer/rulings/item/{ITEM_A}"),
        "/explorer/rulings".to_string(),
        "/explorer/rulings/clusters".to_string(),
    ] {
        let res = app.get_as(&uri, &sid).await;
        assert_eq!(res.status, StatusCode::OK, "{uri}: {}", res.body);
        assert!(
            !res.body.contains("<script>alert(1)"),
            "raw script tag leaked on {uri}"
        );
        assert!(
            res.body.contains("&#60;script&#62;alert(1)"),
            "{uri}: {}",
            res.body
        );
    }
}

// ---- /rulings/clusters -----------------------------------------------------------

const CITED: &str = "c17ed000-0000-4c4b-9a52-3f0d1e2c7a10";

/// A dossier with stakes and three context entries: one citing a claim, one
/// with a free-text ref only, one whose ref looks like a script URL and
/// whose claim id is malformed.
fn dossier_with_context() -> Value {
    let mut d = dossier(ITEM_A, "Which way for item A?", None);
    d["stakes"] = json!("Synthetic stakes: a late answer blocks the build.");
    d["context"] = json!([
        {"kind": "graph", "ref": "claim c17ed000", "title": "Synthetic cited claim",
         "excerpt": "Synthetic excerpt of the claim.", "why": "Synthetic reason it matters.",
         "claim_id": CITED},
        {"kind": "code", "ref": "src/synthetic.rs", "title": "Synthetic code",
         "excerpt": "", "why": ""},
        {"kind": "doc", "ref": "javascript:alert(2)", "title": HOSTILE,
         "excerpt": HOSTILE, "why": HOSTILE, "claim_id": "not-a-uuid"}
    ]);
    d
}

/// The item page shows the dossier's stakes and a Context section: each
/// entry's kind, title, ref, excerpt and why, escaped; the ref links to the
/// Explorer claim page only when the entry carries a claim id, and a
/// free-text ref is never put in a link.
#[tokio::test]
async fn the_item_page_shows_stakes_and_the_evidence_context() {
    let app = spawn().await;
    let d = dossier_with_context();
    let item = docket_item(
        ITEM_A,
        "Synthetic backlog item A needs a decision",
        &["decision"],
        "open",
        Some((DOSSIER_NEW, d.clone())),
        None,
        0,
    );
    Mock::given(method("GET"))
        .and(path(item_path(ITEM_A)))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "item": item, "rulings": [],
            "dossiers": [{"claim_id": DOSSIER_NEW, "created_at": "2026-12-02T00:00:00Z", "dossier": d}]
        })))
        .mount(&app.upstream)
        .await;
    let sid = app.sign_in("tok");
    let res = app
        .get_as(&format!("/explorer/rulings/item/{ITEM_A}"), &sid)
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    let body = &res.body;
    assert!(body.contains("dossier__stakes"), "{body}");
    assert!(
        body.contains("Synthetic stakes: a late answer blocks the build."),
        "{body}"
    );
    assert!(body.contains("dossier__context"), "{body}");
    for text in [
        "Synthetic cited claim",
        "Synthetic excerpt of the claim.",
        "Synthetic reason it matters.",
        "Synthetic code",
        ">src/synthetic.rs<",
    ] {
        assert!(body.contains(text), "missing {text}: {body}");
    }
    for kind in ["graph", "code", "doc"] {
        assert!(
            body.contains(&format!("<span class=\"label-chip\">{kind}</span>")),
            "kind {kind}: {body}"
        );
    }
    assert!(
        body.contains(&format!(
            "<a class=\"mono\" href=\"/explorer/claim/{CITED}\">claim c17ed000</a>"
        )),
        "a cited claim links to its Explorer claim page: {body}"
    );
    assert!(
        !body.contains("href=\"javascript:"),
        "a free-text ref is never a link: {body}"
    );
    assert!(
        body.contains("<span class=\"mono\">javascript:alert(2)</span>"),
        "an entry with a malformed claim id shows its ref as text: {body}"
    );
    assert!(!body.contains("<script>alert(1)"), "{body}");
    assert_eq!(
        body.matches("&#60;script&#62;alert(1)").count(),
        3,
        "title, excerpt and why escaped: {body}"
    );
    let stakes = body.find("dossier__stakes").unwrap();
    let options = body.find("dossier-options").unwrap();
    let context = body.find("dossier__context").unwrap();
    assert!(
        stakes < options && options < context,
        "stakes before the options, context after the recommendation: {body}"
    );
}

/// A recommendation whose option key is blank names no option: the item
/// page shows its rationale but no empty "Recommended:" line.
#[tokio::test]
async fn a_blank_recommended_key_shows_the_rationale_without_an_empty_label() {
    let app = spawn().await;
    let mut detail = full_item_detail();
    let blank = json!({"option_key": "  ", "rationale": "Synthetic rationale for a blank key"});
    detail["item"]["dossier"]["recommendation"] = blank.clone();
    detail["dossiers"][0]["dossier"]["recommendation"] = blank;
    Mock::given(method("GET"))
        .and(path(item_path(ITEM_A)))
        .respond_with(ResponseTemplate::new(200).set_body_json(detail))
        .mount(&app.upstream)
        .await;
    let sid = app.sign_in("tok");
    let res = app
        .get_as(&format!("/explorer/rulings/item/{ITEM_A}"), &sid)
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert!(
        res.body.contains("Synthetic rationale for a blank key"),
        "{}",
        res.body
    );
    assert!(!res.body.contains("Recommended:"), "{}", res.body);
}

/// A dossier filed without stakes or context renders neither block.
#[tokio::test]
async fn an_item_without_stakes_or_context_shows_neither() {
    let app = spawn().await;
    Mock::given(method("GET"))
        .and(path(item_path(ITEM_A)))
        .respond_with(ResponseTemplate::new(200).set_body_json(full_item_detail()))
        .mount(&app.upstream)
        .await;
    let sid = app.sign_in("tok");
    let res = app
        .get_as(&format!("/explorer/rulings/item/{ITEM_A}"), &sid)
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert!(res.body.contains("Which way for item A?"), "{}", res.body);
    assert!(!res.body.contains("dossier__stakes"), "{}", res.body);
    assert!(!res.body.contains("dossier__context"), "{}", res.body);
}

/// Each docket list row and cluster row shows its dossier's recommended
/// option by label; a row without a dossier or a recommendation, or whose
/// recommendation has a blank option key, shows none.
#[tokio::test]
async fn a_docket_row_shows_the_recommended_option() {
    const ITEM_D: &str = "1d1d1d1d-0000-4c4b-9a52-3f0d1e2c7a10";
    const DOSSIER_D: &str = "d0d0d0d0-0003-4c4b-9a52-3f0d1e2c7a10";
    let app = spawn().await;
    let mut no_rec = dossier(ITEM_C, "Which way for item C?", None);
    no_rec["recommendation"] = Value::Null;
    let item_c = docket_item(
        ITEM_C,
        "Synthetic item C without a recommendation",
        &["decision"],
        "open",
        Some((DOSSIER_OLD, no_rec)),
        None,
        0,
    );
    let mut blank_rec = dossier(ITEM_D, "Which way for item D?", None);
    blank_rec["recommendation"] = json!({"option_key": "  ", "rationale": "r"});
    let item_d = docket_item(
        ITEM_D,
        "Synthetic item D with a blank recommended key",
        &["decision"],
        "open",
        Some((DOSSIER_D, blank_rec)),
        None,
        0,
    );
    let items = json!([open_item_a(), ruled_item_b(), item_c, item_d]);
    mount_docket(&app, json!({"items": items, "next_cursor": null})).await;
    Mock::given(method("GET"))
        .and(path(CLUSTERS))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "clusters": [{"cluster": "cluster-one", "items": items}]
        })))
        .mount(&app.upstream)
        .await;
    let sid = app.sign_in("tok");
    for uri in ["/explorer/rulings", "/explorer/rulings/clusters"] {
        let res = app.get_as(uri, &sid).await;
        assert_eq!(res.status, StatusCode::OK, "{uri}: {}", res.body);
        let body = &res.body;
        assert_eq!(
            body.matches("Recommended: <strong>Option Beta</strong>")
                .count(),
            1,
            "{uri}: item A's row names its recommended option: {body}"
        );
        assert_eq!(
            body.matches("Recommended:").count(),
            1,
            "{uri}: rows without a recommendation show none: {body}"
        );
    }
}

/// Clusters default to every status, forward a chosen tab, list each
/// cluster's items with links to their dossier pages, and mark a singleton
/// (keyed by its own item id) as one.
#[tokio::test]
async fn the_clusters_page_groups_conflict_items() {
    let app = spawn().await;
    let conflict_a = docket_item(
        ITEM_A,
        "Synthetic conflict A",
        &["graph_conflict"],
        "open",
        Some((DOSSIER_NEW, dossier(ITEM_A, "Q A", Some("cluster-one")))),
        None,
        0,
    );
    let conflict_b = ruled_item_b();
    let lone_c = docket_item(
        ITEM_C,
        "Synthetic lone conflict C",
        &["graph_conflict"],
        "open",
        None,
        None,
        0,
    );
    Mock::given(method("GET"))
        .and(path(CLUSTERS))
        .and(query_param("status", "all"))
        .and(header("authorization", "Bearer tok-me"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "clusters": [
                {"cluster": "cluster-one", "items": [conflict_a, conflict_b]},
                {"cluster": ITEM_C, "items": [lone_c]}
            ]
        })))
        .expect(1)
        .mount(&app.upstream)
        .await;
    let sid = app.sign_in("tok-me");
    let res = app.get_as("/explorer/rulings/clusters", &sid).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    let body = &res.body;
    assert!(body.contains("cluster-one"), "{body}");
    assert!(body.contains("2 items"), "{body}");
    assert!(body.contains("Synthetic conflict A"));
    assert!(body.contains("Synthetic conflict item B"));
    assert!(body.contains("Synthetic lone conflict C"));
    assert!(
        body.contains("Unclustered item"),
        "a singleton keyed by its own item id is labelled as one: {body}"
    );
    for id in [ITEM_A, ITEM_B, ITEM_C] {
        assert!(
            body.contains(&format!("href=\"/explorer/rulings/item/{id}\"")),
            "{id}: {body}"
        );
    }
    assert!(
        body.contains("href=\"/explorer/rulings/clusters?status=all\" aria-current=\"page\""),
        "{body}"
    );
    app.upstream.verify().await;
}

#[tokio::test]
async fn the_clusters_tab_is_forwarded_and_an_unknown_one_is_all() {
    for (asked, sent) in [("open", "open"), ("ruled", "ruled"), ("bogus", "all")] {
        let app = spawn().await;
        Mock::given(method("GET"))
            .and(path(CLUSTERS))
            .and(query_param("status", sent))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"clusters": []})))
            .expect(1)
            .mount(&app.upstream)
            .await;
        let sid = app.sign_in("tok");
        let res = app
            .get_as(&format!("/explorer/rulings/clusters?status={asked}"), &sid)
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.body);
        assert!(res.body.contains("No conflict clusters"), "{}", res.body);
        app.upstream.verify().await;
    }
}

#[tokio::test]
async fn the_clusters_page_degrades_when_the_api_is_missing() {
    let app = spawn().await;
    Mock::given(method("GET"))
        .and(path(CLUSTERS))
        .respond_with(ResponseTemplate::new(404))
        .mount(&app.upstream)
        .await;
    let sid = app.sign_in("tok");
    let res = app.get_as("/explorer/rulings/clusters", &sid).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert!(
        res.body.contains("does not serve the rulings docket yet"),
        "{}",
        res.body
    );
}

/// A session that expires mid-page still ends in sign-in, not a degraded
/// section.
#[tokio::test]
async fn an_upstream_401_on_the_docket_ends_the_session() {
    let app = spawn().await;
    Mock::given(method("GET"))
        .and(path(DOCKET))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": "Unauthorized", "message": "expired"
        })))
        .mount(&app.upstream)
        .await;
    let sid = app.sign_in("tok");
    let res = app.get_as("/explorer/rulings", &sid).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.body);
}
