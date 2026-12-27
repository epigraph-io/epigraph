//! `GET /r/:kind/:id` through the router (backlog 11855c7e): the kinds it
//! redirects, a claim's version pin, and the choice between JSON and the
//! Explorer's page. The decisions made from the request alone are unit tests
//! of `routes/records.rs`.
//!
//! The pin's arms run on two states: `app role`, both pools on the
//! application role with row security in force, and `predicate only`, a
//! stamped pool on the harness role, where the in-query predicate alone
//! decides.
#![cfg(feature = "db")]

#[allow(dead_code)]
mod common;
mod viewer_fixture;

use axum::{body::Body, http::Request, Router};
use epigraph_api::routes::records::parse_explorer_base;
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
use viewer_fixture::{
    database_url_for, downgraded_pool, scoped_pool, seed_agent_with_group, seed_group_claim,
    seed_public_claim,
};

const EXPLORER: &str = "https://explorer.example";
const JSON: &str = "application/json";

async fn routers(pool: &PgPool) -> [(&'static str, Router); 2] {
    let raw = downgraded_pool(pool, "epigraph_app").await;
    let url = database_url_for(pool).await;
    let app_role =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let harness = scoped_pool(pool).await;
    [("app role", app_role), ("predicate only", harness)].map(|(label, scoped)| {
        let mut state = AppState::with_db(raw.clone(), ApiConfig::default())
            .with_dev_jwt_fallback()
            .with_explorer_base(Some(parse_explorer_base(EXPLORER).unwrap()));
        state.scoped = Some(scoped);
        (label, epigraph_api::routes::create_router(state))
    })
}

#[derive(Debug, PartialEq, Eq)]
struct Answer {
    status: u16,
    location: Option<String>,
    link: Option<String>,
    vary: Option<String>,
    cache: Option<String>,
    body: String,
}

impl Answer {
    /// With `id` replaced, to compare the answers for two ids.
    fn without(self, id: Uuid) -> Self {
        let cut = |s: String| s.replace(&id.to_string(), "<id>");
        Self {
            location: self.location.map(cut),
            link: self.link.map(cut),
            body: cut(self.body),
            ..self
        }
    }
}

async fn get(app: &Router, agent: Uuid, path: &str, accept: &str) -> Answer {
    let token = common::mint_token_with_agent(&["claims:read"], agent);
    let response = app
        .clone()
        .oneshot(
            Request::get(path)
                .header("authorization", format!("Bearer {token}"))
                .header("accept", accept)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let header = |name: &str| {
        let value = response.headers().get(name)?;
        Some(value.to_str().unwrap().to_string())
    };
    let (location, link) = (header("location"), header("link"));
    let (vary, cache) = (header("vary"), header("cache-control"));
    Answer {
        status: response.status().as_u16(),
        location,
        link,
        vary,
        cache,
        body: String::from_utf8(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap(),
    }
}

/// The path `location` names, resolved against the address `at`.
fn followed(at: &str, location: &str) -> String {
    let base = reqwest::Url::parse(&format!("http://api.example{at}")).unwrap();
    base.join(location).unwrap().path().to_string()
}

async fn hash_of(pool: &PgPool, claim: Uuid) -> String {
    sqlx::query_scalar("SELECT encode(content_hash, 'hex') FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("content hash")
}

async fn supersede(pool: &PgPool, claim: Uuid, agent: Uuid, content: &str) -> Uuid {
    let (successor, _) = epigraph_db::ClaimRepository::supersede(
        pool,
        epigraph_core::ClaimId::from_uuid(claim),
        content,
        epigraph_core::TruthValue::new(0.7).expect("in range"),
        "reworded",
        epigraph_db::SupersedeActor::new(agent, epigraph_db::SupersedeTool::SupersedeClaim),
    )
    .await
    .expect("supersede");
    successor
}

/// Each kind's address leads to the route that reads that kind: for an id
/// nothing has, the redirect is the same and the read route's own 404 follows.
#[sqlx::test(migrations = "../../migrations")]
async fn an_address_leads_to_the_route_that_reads_its_kind(pool: PgPool) {
    let (agent, _) = seed_agent_with_group(&pool, "addr-kinds").await;
    let (_, app) = &routers(&pool).await[0];
    let id = Uuid::new_v4();
    for (kind, entity) in [
        ("edge", "edge"),
        ("paper", "paper"),
        ("run", "experiment"),
        ("analysis", "analysis"),
        ("evidence", "evidence"),
    ] {
        let at = format!("/r/{kind}/{id}");
        let answer = get(app, agent, &at, JSON).await;
        assert_eq!(answer.status, 303, "{kind}: {}", answer.body);
        assert_eq!(answer.vary.as_deref(), Some("Authorization, Accept"));
        assert_eq!(answer.cache.as_deref(), Some("private, no-store"));
        let read = get(app, agent, &followed(&at, &answer.location.unwrap()), JSON).await;
        assert_eq!(read.status, 404, "{kind}");
        let body: serde_json::Value = serde_json::from_str(&read.body).expect("the route's own");
        assert_eq!(body["details"]["entity"], entity, "{kind}");
    }
    assert_eq!(
        get(app, agent, &format!("/r/trace/{id}"), JSON)
            .await
            .status,
        404
    );
    assert_eq!(get(app, agent, "/r/claim/nope", JSON).await.status, 400);
}

/// A pin still leads to the wording it pinned after the claim is superseded,
/// and then names the successor, whose own pin is its own hash.
#[sqlx::test(migrations = "../../migrations")]
async fn a_pin_survives_supersession_and_names_the_successor(pool: PgPool) {
    let (author, _) = seed_agent_with_group(&pool, "pin-author").await;
    let (reader, _) = seed_agent_with_group(&pool, "pin-reader").await;
    let old = seed_public_claim(&pool, author, "the first wording").await;
    let pin = hash_of(&pool, old).await;
    let at = format!("/r/claim/{old}?v={pin}");
    let before = get(&routers(&pool).await[0].1, reader, &at, JSON).await;
    assert_eq!((before.status, before.link), (303, None));

    let new = supersede(&pool, old, author, "the second wording").await;
    let new_pin = hash_of(&pool, new).await;
    assert_ne!(pin, new_pin, "CALIBRATION");
    for (label, app) in &routers(&pool).await {
        let answer = get(app, reader, &at, JSON).await;
        assert_eq!(answer.status, 303, "{label}: {}", answer.body);
        assert_eq!(answer.location, before.location, "{label}");
        let link = answer.link.expect("a successor");
        let successor = link
            .strip_prefix('<')
            .and_then(|l| l.strip_suffix(">; rel=\"successor-version\""))
            .expect("a successor-version link");
        assert_eq!(followed(&at, successor), format!("/r/claim/{new}"));
        let read = get(app, reader, &followed(&at, &answer.location.unwrap()), JSON).await;
        assert!(read.body.contains("the first wording"), "{label}");

        // Hex in either case; the page too; and the newest has no successor.
        let upper = format!("/r/claim/{old}?v={}", pin.to_uppercase());
        assert_eq!(get(app, reader, &upper, JSON).await.status, 303, "{label}");
        let page = get(app, reader, &at, "text/html").await;
        assert_eq!(page.location, Some(format!("{EXPLORER}/claim/{old}")));
        assert!(page.link.is_some(), "{label}");
        let newest = get(app, reader, &format!("/r/claim/{new}?v={new_pin}"), JSON).await;
        assert_eq!((newest.status, newest.link), (303, None), "{label}");
    }
}

/// With a pin, a claim the caller cannot read, one of other content and an id
/// nothing has are one answer, in either form; without one, every id is
/// redirected alike.
#[sqlx::test(migrations = "../../migrations")]
async fn an_address_does_not_tell_an_unreadable_claim_from_an_unknown_one(pool: PgPool) {
    let (member, group) = seed_agent_with_group(&pool, "hide-member").await;
    let (stranger, _) = seed_agent_with_group(&pool, "hide-stranger").await;
    let secret = seed_group_claim(&pool, member, group, "a private wording").await;
    let open = seed_public_claim(&pool, member, "a public wording").await;
    let pin = hash_of(&pool, secret).await;
    let unknown = Uuid::new_v4();
    for (label, app) in &routers(&pool).await {
        for accept in [JSON, "text/html"] {
            let ask = |agent: Uuid, id: Uuid, query: String| async move {
                let answer = get(app, agent, &format!("/r/claim/{id}{query}"), accept).await;
                answer.without(id)
            };
            let pinned = format!("?v={pin}");
            assert_eq!(
                ask(member, secret, pinned.clone()).await.status,
                303,
                "{label}"
            );
            let missing = ask(stranger, unknown, pinned.clone()).await;
            assert_eq!(missing.status, 404, "{label}");
            assert_eq!(
                ask(stranger, secret, pinned.clone()).await,
                missing,
                "{label}"
            );
            assert_eq!(ask(stranger, open, pinned).await, missing, "{label}");

            let bare = ask(stranger, unknown, String::new()).await;
            assert_eq!(bare.status, 303, "{label}");
            assert_eq!(ask(stranger, secret, String::new()).await, bare, "{label}");
        }
        // Refused for what was asked, before the id matters.
        for (query, accept, status) in [
            (format!("?v={pin}"), "application/ld+json", 406),
            (String::new(), "application/ld+json", 406),
            ("?v=nope".to_string(), JSON, 400),
        ] {
            for id in [unknown, secret, open] {
                let answer = get(app, stranger, &format!("/r/claim/{id}{query}"), accept).await;
                assert_eq!(answer.status, status, "{label}: {query}");
                assert_eq!(answer.vary.as_deref(), Some("Authorization, Accept"));
            }
        }
    }
}

/// The successor is named only to a caller who may read it. A claim that was
/// replaced has one, as a revised one does; a retracted claim has none.
#[sqlx::test(migrations = "../../migrations")]
async fn a_pin_names_only_a_successor_the_caller_reads(pool: PgPool) {
    let (member, group) = seed_agent_with_group(&pool, "succ-member").await;
    let (stranger, _) = seed_agent_with_group(&pool, "succ-stranger").await;
    let old = seed_public_claim(&pool, member, "public, then revised").await;
    let new = supersede(&pool, old, member, "revised, then private").await;
    sqlx::query("UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(new)
        .bind(group)
        .execute(&pool)
        .await
        .expect("narrow the successor");
    let retracted = seed_public_claim(&pool, member, "retracted").await;
    let replaced = seed_public_claim(&pool, member, "replaced").await;
    let other = seed_public_claim(&pool, member, "what retired them").await;
    for (claim, kind) in [(retracted, "retraction"), (replaced, "replaced")] {
        sqlx::query(
            "UPDATE claims SET is_current = false, retired_kind = $4, retired_into = $2, \
                 retired_at = now(), retired_by = $3 WHERE id = $1",
        )
        .bind(claim)
        .bind(other)
        .bind(member)
        .bind(kind)
        .execute(&pool)
        .await
        .expect(kind);
    }
    let address = |id: Uuid, pin: String| format!("/r/claim/{id}?v={pin}");
    let revised = address(old, hash_of(&pool, old).await);
    let retracted = address(retracted, hash_of(&pool, retracted).await);
    let replaced = address(replaced, hash_of(&pool, replaced).await);
    for (label, app) in &routers(&pool).await {
        let mine = get(app, member, &revised, JSON).await;
        assert!(
            mine.link.expect("named").contains(&new.to_string()),
            "{label}"
        );
        let theirs = get(app, stranger, &revised, JSON).await;
        assert_eq!((theirs.status, theirs.link), (303, None), "{label}");
        let answer = get(app, member, &retracted, JSON).await;
        assert_eq!((answer.status, answer.link), (303, None), "{label}");
        let answer = get(app, stranger, &replaced, JSON).await;
        assert_eq!(
            (answer.status, answer.link),
            (
                303,
                Some(format!("<../claim/{other}>; rel=\"successor-version\""))
            ),
            "{label}"
        );
    }
}
