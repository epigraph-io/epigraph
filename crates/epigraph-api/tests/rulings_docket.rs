#![cfg(feature = "db")]
//! The Rulings Docket read API (`routes/rulings_docket.rs`, backlog
//! f717ae8c wave 1): `GET /api/v1/rulings/docket`, `/docket/:item_id` and
//! `/clusters`, driven through `create_router` over a fresh database.
//!
//! Items, dossiers and rulings are seeded directly, with synthetic text only.
//! Dossiers and rulings are owned by a TEAM group the member writes, with
//! group visibility, as the write wave files them. What is pinned:
//!
//! * status: `open` with no ruling, `ruled` with one, `moot` when the current
//!   ruling's choice is `moot`; a superseded ruling does not count;
//! * the current ruling is the newest by `properties.ruling.ruled_at` (not by
//!   `created_at`), a missing `ruled_at` or one later than the ruling's own
//!   `created_at` falls back to `created_at`, and a tie goes to the larger id; the detail lists the
//!   current ruling first;
//! * THE dossier is the newest by `created_at`, the detail lists dossiers
//!   newest first, and the list names the same dossier as the detail;
//! * a superseded item, and a claim with no docket label, are neither listed
//!   nor served by the detail (404);
//! * a claim labelled `operator-ruling` is a ruling record, never an item,
//!   even with a docket label: not listed under any status or in a cluster,
//!   and the detail answers 404;
//! * an item labelled `resolved` with no ruling is `resolved`: off the `open`
//!   list, on `resolved` and `all`, served by the detail; a ruling on it
//!   outranks the label;
//! * `label` filters to one docket label; a bad `status`, `label` or `after`
//!   is a 400;
//! * keyset paging under a status filter visits each item once, across the
//!   list's internal scan batches (at least `MIN_SCAN_BATCH` items each);
//! * conflict clusters group `graph_conflict` items by their dossier's
//!   `cluster`, singletons keyed by the item id;
//! * a PUBLIC claim carrying a companion label (which any `claims:write`
//!   caller can file), and a team claim with a companion-shaped property but
//!   no companion label, are neither a ruling nor a dossier;
//! * a caller outside the team sees every public item but no dossier and no
//!   ruling, on the application role (row security) AND on a superuser
//!   scoped pool where only the in-query predicate can hide them, each arm
//!   calibrated by the member seeing them on the same state.

#[allow(dead_code)]
mod common;

#[path = "viewer_fixture.rs"]
mod viewer_fixture;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use chrono::{DateTime, Duration, TimeZone, Utc};
use epigraph_api::routes::create_router;
use epigraph_api::routes::rulings_docket::MIN_SCAN_BATCH;
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

// ── states ──

/// Application role on both pools: row security applies everywhere.
async fn app_role_state(pool: &PgPool) -> AppState {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: the arm is vacuous"
    );
    let url = viewer_fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let raw = viewer_fixture::downgraded_pool(pool, "epigraph_app").await;
    let mut state = AppState::with_db(raw, ApiConfig::default()).with_dev_jwt_fallback();
    state.scoped = Some(scoped);
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    state
}

/// The scoped pool is the SUPERUSER login, so only the in-query visibility
/// predicate can hide a row read through `read_as`.
async fn predicate_only_state(pool: &PgPool) -> AppState {
    let raw = viewer_fixture::downgraded_pool(pool, "epigraph_app").await;
    let scoped = viewer_fixture::scoped_pool(pool).await;
    let privileged: bool = sqlx::query_scalar(
        "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(scoped.inner())
    .await
    .expect("role of the scoped pool");
    assert!(
        privileged,
        "CALIBRATION: the scoped pool must bypass row security"
    );
    let mut state = AppState::with_db(raw, ApiConfig::default()).with_dev_jwt_fallback();
    state.scoped = Some(scoped);
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    state
}

async fn get(state: &AppState, agent: Uuid, uri: &str) -> (StatusCode, Value) {
    let token = common::mint_token_with_agent(&["claims:read"], agent);
    let resp = create_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn get_ok(state: &AppState, agent: Uuid, uri: &str) -> Value {
    let (status, body) = get(state, agent, uri).await;
    assert_eq!(status, StatusCode::OK, "{uri}: {body}");
    body
}

// ── seeding ──

async fn team(pool: &PgPool, label: &str) -> Uuid {
    let id = Uuid::new_v4();
    let key: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, $2, 'did:epigraph:test-team:' || $1::text, $3, 'team')",
    )
    .bind(id)
    .bind(label)
    .bind(&key)
    .execute(pool)
    .await
    .expect("seed team");
    id
}

async fn add_writer(pool: &PgPool, group: Uuid, agent: Uuid) {
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'writer')",
    )
    .bind(group)
    .bind(agent)
    .execute(pool)
    .await
    .expect("seed writer membership");
}

struct Seed<'a> {
    id: Uuid,
    agent: Uuid,
    content: &'a str,
    labels: &'a [&'a str],
    properties: Value,
    visibility: &'a str,
    owner: Uuid,
    created_at: DateTime<Utc>,
    is_current: bool,
}

async fn seed(pool: &PgPool, s: Seed<'_>) -> Uuid {
    let hash: Vec<u8> = Uuid::new_v4()
        .as_bytes()
        .iter()
        .chain(Uuid::new_v4().as_bytes())
        .copied()
        .collect();
    let labels: Vec<String> = s.labels.iter().map(|l| (*l).to_string()).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, labels, properties, created_at) \
         VALUES ($1, $2, $3, 0.5, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(s.id)
    .bind(s.content)
    .bind(&hash)
    .bind(s.agent)
    .bind(s.is_current)
    .bind(s.visibility)
    .bind(s.owner)
    .bind(&labels)
    .bind(&s.properties)
    .bind(s.created_at)
    .execute(pool)
    .await
    .expect("seed claim");
    s.id
}

/// The people and groups of a scenario.
struct World {
    author: Uuid,
    member: Uuid,
    outsider: Uuid,
    world: Uuid,
    team: Uuid,
    t0: DateTime<Utc>,
}

async fn world(pool: &PgPool) -> World {
    let (author, _) = viewer_fixture::seed_agent_with_group(pool, "docket-author").await;
    let (member, _) = viewer_fixture::seed_agent_with_group(pool, "docket-member").await;
    let (outsider, _) = viewer_fixture::seed_agent_with_group(pool, "docket-outsider").await;
    let team = team(pool, "docket-fixture-team").await;
    add_writer(pool, team, member).await;
    World {
        author,
        member,
        outsider,
        world: viewer_fixture::world_group(pool).await,
        team,
        t0: Utc.with_ymd_and_hms(2026, 11, 1, 12, 0, 0).unwrap(),
    }
}

impl World {
    /// A public item authored by `author`, created `minutes` after `t0`.
    async fn item(&self, pool: &PgPool, labels: &[&str], minutes: i64, current: bool) -> Uuid {
        let content = format!("synthetic docket item {minutes}");
        seed(
            pool,
            Seed {
                id: Uuid::new_v4(),
                agent: self.author,
                content: &content,
                labels,
                properties: json!({}),
                visibility: "public",
                owner: self.world,
                created_at: self.t0 + Duration::minutes(minutes),
                is_current: current,
            },
        )
        .await
    }

    /// A team-owned ruling on `item`.
    #[allow(clippy::too_many_arguments)]
    async fn ruling(
        &self,
        pool: &PgPool,
        id: Uuid,
        item: &str,
        choice: &str,
        ruled_at: Option<DateTime<Utc>>,
        created_minutes: i64,
        current: bool,
    ) -> Uuid {
        let mut ruling = json!({"item_id": item, "choice": choice, "note": "synthetic note"});
        if let Some(at) = ruled_at {
            ruling["ruled_at"] = json!(at.to_rfc3339());
        }
        let content = format!("Ruling on {item}: {choice}. synthetic {id}");
        seed(
            pool,
            Seed {
                id,
                agent: self.member,
                content: &content,
                labels: &["operator-ruling"],
                properties: json!({ "ruling": ruling }),
                visibility: "group",
                owner: self.team,
                created_at: self.t0 + Duration::minutes(created_minutes),
                is_current: current,
            },
        )
        .await
    }

    /// A team-owned dossier on `item`.
    async fn dossier(
        &self,
        pool: &PgPool,
        item: &str,
        cluster: Option<&str>,
        created_minutes: i64,
    ) -> Uuid {
        let content = format!("Dossier for {item}: synthetic question {created_minutes}");
        seed(
            pool,
            Seed {
                id: Uuid::new_v4(),
                agent: self.member,
                content: &content,
                labels: &["ruling-dossier"],
                properties: json!({ "dossier": {
                    "item_id": item,
                    "question": format!("synthetic question {created_minutes}"),
                    "background": "synthetic background",
                    "options": [{
                        "key": "a", "label": "synthetic option",
                        "consequence": "synthetic", "effort": "small", "follow_up": "none"
                    }],
                    "recommendation": {"option_key": "a", "rationale": "synthetic"},
                    "cluster": cluster,
                }}),
                visibility: "group",
                owner: self.team,
                created_at: self.t0 + Duration::minutes(created_minutes),
                is_current: true,
            },
        )
        .await
    }

    /// A claim that LOOKS like a companion (`properties`) but must not count:
    /// wrong visibility or missing label.
    #[allow(clippy::too_many_arguments)]
    async fn forged(
        &self,
        pool: &PgPool,
        agent: Uuid,
        labels: &[&str],
        properties: Value,
        visibility: &str,
        owner: Uuid,
        created_minutes: i64,
    ) -> Uuid {
        let content = format!("synthetic forged companion {created_minutes}");
        seed(
            pool,
            Seed {
                id: Uuid::new_v4(),
                agent,
                content: &content,
                labels,
                properties,
                visibility,
                owner,
                created_at: self.t0 + Duration::minutes(created_minutes),
                is_current: true,
            },
        )
        .await
    }

    fn at(&self, minutes: i64) -> DateTime<Utc> {
        self.t0 + Duration::minutes(minutes)
    }
}

/// Two fresh ids, the second larger.
fn ordered_pair() -> (Uuid, Uuid) {
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    if a < b {
        (a, b)
    } else {
        (b, a)
    }
}

fn ids(items: &Value) -> Vec<String> {
    items
        .as_array()
        .expect("an array")
        .iter()
        .map(|i| i["item_id"].as_str().expect("item_id").to_string())
        .collect()
}

fn by_id(items: &Value, id: Uuid) -> &Value {
    items
        .as_array()
        .expect("an array")
        .iter()
        .find(|i| i["item_id"] == json!(id.to_string()))
        .unwrap_or_else(|| panic!("item {id} listed"))
}

fn s(id: Uuid) -> String {
    id.to_string()
}

/// The main scenario's ids.
struct Docket {
    i1: Uuid,
    i2: Uuid,
    i3: Uuid,
    i4: Uuid,
    i5: Uuid,
    i6: Uuid,
    i7: Uuid,
    stale_item: Uuid,
    not_docket: Uuid,
    r2_current: Uuid,
    r2_history: Uuid,
    r3_after_filing: Uuid,
    r5_low: Uuid,
    r5_high: Uuid,
    r7_fallback: Uuid,
    d1: Uuid,
    d4_old: Uuid,
    d4_new: Uuid,
}

async fn docket(pool: &PgPool, w: &World) -> Docket {
    // `decision` alone is a decision RECORD; with `backlog` it is an open
    // decision (the docket predicate's term 2), so I1 is an item to every
    // viewer, not only to one who reads its dossier.
    let i1 = w.item(pool, &["decision", "backlog"], 1, true).await;
    let i2 = w.item(pool, &["decision-needed", "backlog"], 2, true).await;
    let i3 = w.item(pool, &["graph_conflict"], 3, true).await;
    let i4 = w.item(pool, &["graph_conflict"], 4, true).await;
    let i5 = w.item(pool, &["graph_conflict", "decision"], 5, true).await;
    let i6 = w.item(pool, &["graph_conflict"], 6, true).await;
    let i7 = w.item(pool, &["graph_conflict"], 7, true).await;
    let stale_item = w.item(pool, &["decision", "backlog"], 8, false).await;
    let not_docket = w.item(pool, &["backlog"], 9, true).await;

    // I1: open, its dossier filed with an UPPER-CASE item id.
    let d1 = w
        .dossier(pool, &s(i1).to_uppercase(), Some("cluster-ignored"), 20)
        .await;

    // Every honoured ruled_at is at or before its claim's created_at, as a
    // real write is (a ruling is filed after it is made).
    // I2: the newer ruled_at was CREATED earlier; a newer superseded ruling
    // with choice `moot` must not count.
    let r2_current = w
        .ruling(
            pool,
            Uuid::new_v4(),
            &s(i2),
            "option-a",
            Some(w.at(25)),
            30,
            true,
        )
        .await;
    let r2_history = w
        .ruling(
            pool,
            Uuid::new_v4(),
            &s(i2),
            "option-b",
            Some(w.at(20)),
            40,
            true,
        )
        .await;
    w.ruling(
        pool,
        Uuid::new_v4(),
        &s(i2),
        "moot",
        Some(w.at(41)),
        41,
        false,
    )
    .await;

    // I3: moot by its newest ruling, over an older real choice.
    w.ruling(
        pool,
        Uuid::new_v4(),
        &s(i3),
        "option-a",
        Some(w.at(31)),
        31,
        true,
    )
    .await;
    w.ruling(
        pool,
        Uuid::new_v4(),
        &s(i3),
        "moot",
        Some(w.at(32)),
        32,
        true,
    )
    .await;
    // ... and a team ruling FILED first (t0+29) but dated after its filing
    // (t0+400, in the past at read time): a ruling cannot be made after it
    // is filed, so its ruled_at is not believed and it falls back to
    // created_at; it cannot outrank the rulings filed after it, now or later.
    let r3_after_filing = w
        .ruling(
            pool,
            Uuid::new_v4(),
            &s(i3),
            "dated-after-filing",
            Some(w.at(400)),
            29,
            true,
        )
        .await;

    // I4: two dossiers; the NEWER (created later) puts it in cluster-alpha.
    let d4_old = w.dossier(pool, &s(i4), Some("cluster-old"), 33).await;
    let d4_new = w.dossier(pool, &s(i4), Some("cluster-alpha"), 34).await;

    // I5: in cluster-alpha too; two rulings tie on ruled_at, the larger id wins.
    w.dossier(pool, &s(i5), Some("cluster-alpha"), 35).await;
    let (r5_low, r5_high) = ordered_pair();
    w.ruling(pool, r5_high, &s(i5), "tie-high", Some(w.at(36)), 36, true)
        .await;
    w.ruling(pool, r5_low, &s(i5), "tie-low", Some(w.at(36)), 37, true)
        .await;

    // I6: no dossier, no ruling: an open singleton.
    // I7: a ruling with NO ruled_at (falls back to created_at = t0+50) beats
    // one whose explicit ruled_at (t0+45) is earlier, though created later.
    let r7_fallback = w
        .ruling(
            pool,
            Uuid::new_v4(),
            &s(i7),
            "fallback-wins",
            None,
            50,
            true,
        )
        .await;
    w.ruling(
        pool,
        Uuid::new_v4(),
        &s(i7),
        "explicit-loses",
        Some(w.at(45)),
        60,
        true,
    )
    .await;
    // A null cluster: still a singleton.
    w.dossier(pool, &s(i7), None, 51).await;

    // Forged companions, none of which may count. I6 must stay an open
    // singleton with no dossier, and I1 must keep d1 as THE dossier:
    // * PUBLIC claims carrying the companion labels, filed by the OUTSIDER
    //   (any `claims:write` caller can file one): a `moot` ruling dated far
    //   in the future, and a newer dossier pulling I6 into cluster-alpha;
    // * team-owned, group-visible claims WITHOUT the companion label but
    //   with a companion-shaped property: a `moot` ruling on I6 and a newer
    //   dossier on I1.
    let far_future = Utc.with_ymd_and_hms(9999, 12, 31, 0, 0, 0).unwrap();
    w.forged(
        pool,
        w.outsider,
        &["operator-ruling"],
        json!({"ruling": {"item_id": s(i6), "choice": "moot", "note": "synthetic forged",
                          "ruled_at": far_future.to_rfc3339()}}),
        "public",
        w.world,
        80,
    )
    .await;
    w.forged(
        pool,
        w.outsider,
        &["ruling-dossier"],
        json!({"dossier": {"item_id": s(i6), "question": "synthetic forged question",
                           "cluster": "cluster-alpha"}}),
        "public",
        w.world,
        81,
    )
    .await;
    w.forged(
        pool,
        w.member,
        &["backlog"],
        json!({"ruling": {"item_id": s(i6), "choice": "moot", "note": "synthetic unlabelled",
                          "ruled_at": w.at(82).to_rfc3339()}}),
        "group",
        w.team,
        82,
    )
    .await;
    w.forged(
        pool,
        w.member,
        &["backlog"],
        json!({"dossier": {"item_id": s(i1), "question": "synthetic unlabelled question",
                           "cluster": "cluster-unlabelled"}}),
        "group",
        w.team,
        83,
    )
    .await;

    // Companions of claims that are not docket items.
    w.ruling(
        pool,
        Uuid::new_v4(),
        &s(not_docket),
        "option-a",
        Some(w.at(70)),
        70,
        true,
    )
    .await;
    w.ruling(
        pool,
        Uuid::new_v4(),
        &s(stale_item),
        "option-a",
        Some(w.at(71)),
        71,
        true,
    )
    .await;

    Docket {
        i1,
        i2,
        i3,
        i4,
        i5,
        i6,
        i7,
        stale_item,
        not_docket,
        r2_current,
        r2_history,
        r3_after_filing,
        r5_low,
        r5_high,
        r7_fallback,
        d1,
        d4_old,
        d4_new,
    }
}

const DOCKET: &str = "/api/v1/rulings/docket";
const CLUSTERS: &str = "/api/v1/rulings/clusters";

#[sqlx::test(migrations = "../../migrations")]
async fn the_docket_derives_status_current_ruling_and_dossier(pool: PgPool) {
    let w = world(&pool).await;
    let d = docket(&pool, &w).await;
    let st = app_role_state(&pool).await;
    let m = w.member;

    // Status lists, newest item first. The default is `open`.
    let open = get_ok(&st, m, DOCKET).await;
    assert_eq!(ids(&open["items"]), vec![s(d.i6), s(d.i4), s(d.i1)], "open");
    assert_eq!(open["next_cursor"], Value::Null);
    let ruled = get_ok(&st, m, &format!("{DOCKET}?status=ruled")).await;
    assert_eq!(
        ids(&ruled["items"]),
        vec![s(d.i7), s(d.i5), s(d.i2)],
        "ruled (a superseded `moot` ruling must not make I2 moot)"
    );
    let moot = get_ok(&st, m, &format!("{DOCKET}?status=moot")).await;
    assert_eq!(ids(&moot["items"]), vec![s(d.i3)], "moot");
    let all = get_ok(&st, m, &format!("{DOCKET}?status=all")).await;
    assert_eq!(
        ids(&all["items"]),
        vec![
            s(d.i7),
            s(d.i6),
            s(d.i5),
            s(d.i4),
            s(d.i3),
            s(d.i2),
            s(d.i1)
        ],
        "all: neither the superseded item nor the unlabelled claim is listed"
    );
    let items = &all["items"];
    for (id, status) in [
        (d.i1, "open"),
        (d.i2, "ruled"),
        (d.i3, "moot"),
        (d.i4, "open"),
        (d.i5, "ruled"),
        (d.i6, "open"),
        (d.i7, "ruled"),
    ] {
        assert_eq!(by_id(items, id)["status"], json!(status), "status of {id}");
    }

    // The current ruling: by ruled_at, not created_at; ties to the larger id;
    // a missing ruled_at falls back to created_at.
    let i2 = by_id(items, d.i2);
    assert_eq!(i2["current_ruling"]["claim_id"], json!(s(d.r2_current)));
    assert_eq!(i2["current_ruling"]["choice"], json!("option-a"));
    assert_eq!(i2["current_ruling"]["is_current"], json!(true));
    assert_eq!(i2["current_ruling"]["author_agent_id"], json!(s(w.member)));
    assert_eq!(i2["current_ruling"]["owner_group_id"], json!(s(w.team)));
    assert_eq!(
        i2["ruling_count"],
        json!(2),
        "the superseded ruling is not counted"
    );
    assert_eq!(
        by_id(items, d.i5)["current_ruling"]["claim_id"],
        json!(s(d.r5_high)),
        "a ruled_at tie goes to the larger id"
    );
    let detail5 = get_ok(&st, m, &format!("{DOCKET}/{}", d.i5)).await;
    assert_eq!(
        detail5["rulings"][1]["claim_id"],
        json!(s(d.r5_low)),
        "the tie's smaller id is history"
    );
    assert_eq!(detail5["rulings"][1]["is_current"], json!(false));
    let detail3 = get_ok(&st, m, &format!("{DOCKET}/{}", d.i3)).await;
    assert_eq!(detail3["item"]["current_ruling"]["choice"], json!("moot"));
    let future = &detail3["rulings"][2];
    assert_eq!(
        future["claim_id"],
        json!(s(d.r3_after_filing)),
        "a ruled_at after the claim's filing does not make a ruling current: it sorts by created_at"
    );
    assert_eq!(future["is_current"], json!(false));
    assert_eq!(future["ruled_at"], json!(w.at(29).to_rfc3339()));
    let i7 = by_id(items, d.i7);
    assert_eq!(i7["current_ruling"]["claim_id"], json!(s(d.r7_fallback)));
    assert_eq!(
        i7["current_ruling"]["ruled_at"],
        json!(w.at(50).to_rfc3339()),
        "a missing ruled_at reports the created_at it fell back to"
    );

    // THE dossier is the newest; an upper-case item id still joins.
    let i4 = by_id(items, d.i4);
    assert_eq!(i4["dossier_claim_id"], json!(s(d.d4_new)));
    assert_eq!(i4["dossier"]["cluster"], json!("cluster-alpha"));
    assert_eq!(i4["dossier"]["options"][0]["key"], json!("a"));
    assert_eq!(by_id(items, d.i1)["dossier_claim_id"], json!(s(d.d1)));
    assert_eq!(by_id(items, d.i6)["dossier"], Value::Null);
    assert_eq!(by_id(items, d.i6)["current_ruling"], Value::Null);
    assert_eq!(by_id(items, d.i6)["ruling_count"], json!(0));

    // label filters to ONE docket label (ANY-of is the default).
    let conflicts = get_ok(&st, m, &format!("{DOCKET}?status=all&label=graph_conflict")).await;
    assert_eq!(
        ids(&conflicts["items"]),
        vec![s(d.i7), s(d.i6), s(d.i5), s(d.i4), s(d.i3)]
    );
    let decisions = get_ok(&st, m, &format!("{DOCKET}?status=all&label=decision")).await;
    assert_eq!(ids(&decisions["items"]), vec![s(d.i5), s(d.i1)]);

    // Refusals.
    for bad in [
        format!("{DOCKET}?status=closed"),
        format!("{DOCKET}?label=backlog"),
        format!("{DOCKET}?after=garbage"),
        format!("{CLUSTERS}?status=closed"),
    ] {
        let (status, body) = get(&st, m, &bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }

    // The detail: rulings current first then newest first; dossiers newest
    // first; the list names the same dossier as the detail.
    let detail = get_ok(&st, m, &format!("{DOCKET}/{}", d.i2)).await;
    let rulings: Vec<(String, bool)> = detail["rulings"]
        .as_array()
        .expect("rulings")
        .iter()
        .map(|r| {
            (
                r["claim_id"].as_str().unwrap().to_string(),
                r["is_current"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        rulings,
        vec![(s(d.r2_current), true), (s(d.r2_history), false)]
    );
    assert_eq!(detail["item"]["status"], json!("ruled"));
    assert_eq!(
        detail["item"]["current_ruling"]["claim_id"],
        json!(s(d.r2_current))
    );
    let detail4 = get_ok(&st, m, &format!("{DOCKET}/{}", d.i4)).await;
    let dossiers: Vec<String> = detail4["dossiers"]
        .as_array()
        .expect("dossiers")
        .iter()
        .map(|e| e["claim_id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(dossiers, vec![s(d.d4_new), s(d.d4_old)]);
    assert_eq!(
        detail4["item"]["dossier_claim_id"],
        by_id(items, d.i4)["dossier_claim_id"]
    );
    assert_eq!(detail4["dossiers"][0]["dossier"]["item_id"], json!(s(d.i4)));

    // 404: superseded item, a claim with no docket label, an unknown id.
    for missing in [d.stale_item, d.not_docket, Uuid::new_v4()] {
        let (status, body) = get(&st, m, &format!("{DOCKET}/{missing}")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{missing}: {body}");
    }

    // Clusters: graph_conflict items by their dossier's cluster.
    let clusters = get_ok(&st, m, CLUSTERS).await;
    let mut want = vec![
        ("cluster-alpha".to_string(), vec![s(d.i5), s(d.i4)]),
        (s(d.i3), vec![s(d.i3)]),
        (s(d.i6), vec![s(d.i6)]),
        (s(d.i7), vec![s(d.i7)]),
    ];
    want.sort();
    assert_eq!(
        cluster_shape(&clusters),
        want,
        "clusters, default status all"
    );
    let open_clusters = get_ok(&st, m, &format!("{CLUSTERS}?status=open")).await;
    let mut want_open = vec![
        ("cluster-alpha".to_string(), vec![s(d.i4)]),
        (s(d.i6), vec![s(d.i6)]),
    ];
    want_open.sort();
    assert_eq!(cluster_shape(&open_clusters), want_open, "open clusters");
}

/// A ruling record carrying a docket label is not an item; a `resolved` item
/// is off the open list but still an item, and a ruling outranks the label.
#[sqlx::test(migrations = "../../migrations")]
async fn ruling_records_are_not_items_and_resolved_items_leave_the_open_list(pool: PgPool) {
    let w = world(&pool).await;
    let open = w.item(&pool, &["decision-needed"], 1, true).await;
    let record = w
        .item(&pool, &["decision", "operator-ruling"], 2, true)
        .await;
    let record_conflict = w
        .item(&pool, &["graph_conflict", "operator-ruling"], 3, true)
        .await;
    let resolved = w
        .item(&pool, &["decision-needed", "backlog", "resolved"], 4, true)
        .await;
    let resolved_ruled = w.item(&pool, &["decision", "resolved"], 5, true).await;
    let resolved_conflict = w
        .item(&pool, &["graph_conflict", "resolved"], 6, true)
        .await;
    w.ruling(
        &pool,
        Uuid::new_v4(),
        &s(resolved_ruled),
        "option-a",
        Some(w.at(20)),
        20,
        true,
    )
    .await;
    // A companion naming the record must not bring it back.
    w.dossier(&pool, &s(record), None, 21).await;
    let st = app_role_state(&pool).await;
    let m = w.member;

    assert_eq!(status_ids(&st, m, "open").await, vec![s(open)], "open");
    assert_eq!(
        status_ids(&st, m, "resolved").await,
        vec![s(resolved_conflict), s(resolved)],
        "resolved: no ruling and the label"
    );
    assert_eq!(
        status_ids(&st, m, "ruled").await,
        vec![s(resolved_ruled)],
        "a ruling outranks the resolved label"
    );
    assert_eq!(status_ids(&st, m, "moot").await, Vec::<String>::new());
    let all = get_ok(&st, m, &format!("{DOCKET}?status=all")).await;
    assert_eq!(
        ids(&all["items"]),
        vec![
            s(resolved_conflict),
            s(resolved_ruled),
            s(resolved),
            s(open)
        ],
        "all: neither ruling record is listed"
    );
    assert_eq!(by_id(&all["items"], resolved)["status"], json!("resolved"));
    assert_eq!(
        by_id(&all["items"], resolved_ruled)["status"],
        json!("ruled")
    );

    let detail = get_ok(&st, m, &format!("{DOCKET}/{resolved}")).await;
    assert_eq!(detail["item"]["status"], json!("resolved"));
    for missing in [record, record_conflict] {
        let (status, body) = get(&st, m, &format!("{DOCKET}/{missing}")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{missing}: {body}");
    }

    let clusters = get_ok(&st, m, CLUSTERS).await;
    assert_eq!(
        cluster_shape(&clusters),
        vec![(s(resolved_conflict), vec![s(resolved_conflict)])],
        "clusters: the resolved conflict item, not the ruling record"
    );
    let open_clusters = get_ok(&st, m, &format!("{CLUSTERS}?status=open")).await;
    assert_eq!(cluster_shape(&open_clusters), Vec::new());
    let resolved_clusters = get_ok(&st, m, &format!("{CLUSTERS}?status=resolved")).await;
    assert_eq!(
        cluster_shape(&resolved_clusters),
        vec![(s(resolved_conflict), vec![s(resolved_conflict)])]
    );
}

/// The docket lists real decisions, not records of decisions already taken
/// (operator ruling on backlog 5ac26a10, part c): a `decision`-only claim is
/// a record and is not listed; `decision` + `backlog`, `docket`, a dossier or
/// a ruling puts a claim on the docket; `decision-record` keeps it off
/// whatever else it carries. A dossier or ruling counts only when the viewer
/// reads it, and a PUBLIC look-alike never counts.
#[sqlx::test(migrations = "../../migrations")]
async fn records_of_decisions_are_off_the_docket_and_open_decisions_are_on_it(pool: PgPool) {
    let w = world(&pool).await;
    let record = w.item(&pool, &["decision"], 1, true).await;
    let open_backlog = w.item(&pool, &["decision", "backlog"], 2, true).await;
    let with_dossier = w.item(&pool, &["decision"], 3, true).await;
    let decision_record = w
        .item(&pool, &["decision-record", "decision", "backlog"], 4, true)
        .await;
    let record_with_dossier = w
        .item(&pool, &["decision-record", "decision"], 5, true)
        .await;
    let with_ruling = w.item(&pool, &["decision"], 6, true).await;
    let docket_only = w.item(&pool, &["docket"], 7, true).await;
    let forged_only = w.item(&pool, &["decision"], 8, true).await;
    let conflict_record = w
        .item(&pool, &["graph_conflict", "decision-record"], 9, true)
        .await;
    let retired_with_dossier = w.item(&pool, &["decision"], 10, false).await;

    // The dossier is filed with an UPPER-CASE item id, as the read joins it.
    w.dossier(&pool, &s(with_dossier).to_uppercase(), None, 20)
        .await;
    w.dossier(&pool, &s(record_with_dossier), None, 21).await;
    w.dossier(&pool, &s(retired_with_dossier), None, 22).await;
    w.ruling(
        &pool,
        Uuid::new_v4(),
        &s(with_ruling),
        "option-a",
        Some(w.at(23)),
        23,
        true,
    )
    .await;
    // A PUBLIC ruling- and dossier-shaped pair any `claims:write` caller could
    // file: neither may put `forged_only` on the docket.
    w.forged(
        &pool,
        w.outsider,
        &["operator-ruling"],
        json!({"ruling": {"item_id": s(forged_only), "choice": "option-a",
                          "note": "synthetic forged"}}),
        "public",
        w.world,
        24,
    )
    .await;
    w.forged(
        &pool,
        w.outsider,
        &["ruling-dossier"],
        json!({"dossier": {"item_id": s(forged_only), "question": "synthetic forged"}}),
        "public",
        w.world,
        25,
    )
    .await;
    let st = app_role_state(&pool).await;
    let m = w.member;

    let all = get_ok(&st, m, &format!("{DOCKET}?status=all")).await;
    assert_eq!(
        ids(&all["items"]),
        vec![
            s(docket_only),
            s(with_ruling),
            s(with_dossier),
            s(open_backlog)
        ],
        "all: the open decisions, the docket item, and the decision records a \
         dossier or a ruling put on the docket; no bare record, no \
         decision-record, no forged companion, nothing retired"
    );
    assert_eq!(
        status_ids(&st, m, "open").await,
        vec![s(docket_only), s(with_dossier), s(open_backlog)],
        "open"
    );
    assert_eq!(
        status_ids(&st, m, "ruled").await,
        vec![s(with_ruling)],
        "a ruling keeps a decision-only claim listed, as ruled"
    );
    assert_eq!(
        by_id(&all["items"], with_dossier)["dossier"]["question"],
        json!("synthetic question 20")
    );
    let decisions = get_ok(&st, m, &format!("{DOCKET}?status=all&label=decision")).await;
    assert_eq!(
        ids(&decisions["items"]),
        vec![s(with_ruling), s(with_dossier), s(open_backlog)],
        "the label filter narrows the docket; it never widens it to records"
    );

    for listed in [open_backlog, with_dossier, with_ruling, docket_only] {
        let (status, body) = get(&st, m, &format!("{DOCKET}/{listed}")).await;
        assert_eq!(status, StatusCode::OK, "{listed}: {body}");
    }
    for unlisted in [
        record,
        decision_record,
        record_with_dossier,
        forged_only,
        conflict_record,
        retired_with_dossier,
    ] {
        let (status, body) = get(&st, m, &format!("{DOCKET}/{unlisted}")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{unlisted}: {body}");
    }
    let clusters = get_ok(&st, m, CLUSTERS).await;
    assert_eq!(
        cluster_shape(&clusters),
        Vec::<(String, Vec<String>)>::new(),
        "a graph_conflict decision-record is not a conflict item"
    );

    // The outsider reads none of the team's companions, so the claims on the
    // docket only by a dossier or a ruling are records to it.
    let o = w.outsider;
    let outsider_all = get_ok(&st, o, &format!("{DOCKET}?status=all")).await;
    assert_eq!(
        ids(&outsider_all["items"]),
        vec![s(docket_only), s(open_backlog)],
        "the outsider: only the items its own reads make items"
    );
    for hidden in [with_dossier, with_ruling] {
        let (status, body) = get(&st, o, &format!("{DOCKET}/{hidden}")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "outsider {hidden}: {body}");
    }
}

async fn status_ids(st: &AppState, agent: Uuid, status: &str) -> Vec<String> {
    ids(&get_ok(st, agent, &format!("{DOCKET}?status={status}")).await["items"])
}

fn cluster_shape(body: &Value) -> Vec<(String, Vec<String>)> {
    body["clusters"]
        .as_array()
        .expect("clusters")
        .iter()
        .map(|c| (c["cluster"].as_str().unwrap().to_string(), ids(&c["items"])))
        .collect()
}

/// Walk `uri` (which already carries a `?`) by `next_cursor`.
async fn walk(state: &AppState, agent: Uuid, uri: &str) -> (Vec<String>, Vec<usize>) {
    let mut walked = Vec::new();
    let mut lens = Vec::new();
    let mut after: Option<String> = None;
    for _ in 0..30 {
        let req = match &after {
            Some(a) => format!("{uri}&after={a}"),
            None => uri.to_string(),
        };
        let body = get_ok(state, agent, &req).await;
        let page = ids(&body["items"]);
        lens.push(page.len());
        walked.extend(page);
        match body["next_cursor"].as_str() {
            Some(c) => after = Some(c.to_string()),
            None => return (walked, lens),
        }
    }
    panic!("the cursor walk did not terminate: {walked:?}");
}

/// The page lengths a walk of `total` items at `limit` should see.
fn page_lens(total: usize, limit: usize) -> Vec<usize> {
    let mut lens = vec![limit; total / limit];
    if !total.is_multiple_of(limit) {
        lens.push(total % limit);
    }
    lens
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_cursor_walk_visits_each_item_once_across_scan_batches(pool: PgPool) {
    let w = world(&pool).await;
    // Two scan batches and a bit more; only the newest item and the second
    // oldest (n=1) are ruled. At limit=1 a status-filtered list scans
    // MIN_SCAN_BATCH items a batch, so each ruled page has to read past the
    // FIRST batch: page 1 to learn whether another ruled item exists, page 2
    // to find n=1 at all, in the last batch.
    let batch = usize::try_from(MIN_SCAN_BATCH).unwrap();
    let total = 2 * batch + 12;
    let newest = i64::try_from(total - 1).unwrap();
    let mut seeded = Vec::new();
    for n in 0..i64::try_from(total).unwrap() {
        let id = w.item(&pool, &["decision", "backlog"], n, true).await;
        if n == newest || n == 1 {
            w.ruling(
                &pool,
                Uuid::new_v4(),
                &s(id),
                "option-a",
                Some(w.at(10_000 + n)),
                10_000 + n,
                true,
            )
            .await;
        }
        seeded.push((n, id));
    }
    seeded.reverse();
    let st = app_role_state(&pool).await;

    let ruled: Vec<String> = seeded
        .iter()
        .filter(|(n, _)| *n == newest || *n == 1)
        .map(|(_, id)| s(*id))
        .collect();
    let (walked, lens) = walk(&st, w.member, &format!("{DOCKET}?status=ruled&limit=1")).await;
    assert_eq!(walked, ruled, "ruled, limit=1");
    assert_eq!(lens, vec![1, 1], "no empty trailing page");

    let open: Vec<String> = seeded
        .iter()
        .filter(|(n, _)| *n != newest && *n != 1)
        .map(|(_, id)| s(*id))
        .collect();
    let (walked, lens) = walk(&st, w.member, &format!("{DOCKET}?status=open&limit=90")).await;
    assert_eq!(walked, open, "open, limit=90");
    assert_eq!(lens, page_lens(open.len(), 90));

    let all: Vec<String> = seeded.iter().map(|(_, id)| s(*id)).collect();
    let (walked, lens) = walk(&st, w.member, &format!("{DOCKET}?status=all&limit=100")).await;
    assert_eq!(walked, all, "all, limit=100");
    assert_eq!(lens, page_lens(all.len(), 100));
}

/// The outsider reads every public item and none of the team's companions;
/// the member, on the SAME state, reads them (the calibration).
async fn outsider_sees_no_team_companions(st: &AppState, w: &World, d: &Docket, arm: &str) {
    // Calibration: the member sees the ruling and the dossier on this arm.
    let member_all = get_ok(st, w.member, &format!("{DOCKET}?status=all")).await;
    assert_eq!(
        by_id(&member_all["items"], d.i2)["current_ruling"]["claim_id"],
        json!(s(d.r2_current)),
        "{arm}: CALIBRATION, the member reads the team's ruling"
    );
    assert_eq!(
        by_id(&member_all["items"], d.i4)["dossier_claim_id"],
        json!(s(d.d4_new)),
        "{arm}: CALIBRATION, the member reads the team's dossier"
    );

    let o = w.outsider;
    let all = get_ok(st, o, &format!("{DOCKET}?status=all")).await;
    assert_eq!(
        ids(&all["items"]),
        vec![
            s(d.i7),
            s(d.i6),
            s(d.i5),
            s(d.i4),
            s(d.i3),
            s(d.i2),
            s(d.i1)
        ],
        "{arm}: the outsider reads every public item"
    );
    for item in all["items"].as_array().unwrap() {
        assert_eq!(item["status"], json!("open"), "{arm}: {item}");
        assert_eq!(item["dossier"], Value::Null, "{arm}: {item}");
        assert_eq!(item["dossier_claim_id"], Value::Null, "{arm}: {item}");
        assert_eq!(item["current_ruling"], Value::Null, "{arm}: {item}");
        assert_eq!(item["ruling_count"], json!(0), "{arm}: {item}");
    }
    let ruled = get_ok(st, o, &format!("{DOCKET}?status=ruled")).await;
    assert_eq!(ids(&ruled["items"]), Vec::<String>::new(), "{arm}: ruled");

    let detail = get_ok(st, o, &format!("{DOCKET}/{}", d.i2)).await;
    assert_eq!(detail["rulings"], json!([]), "{arm}: detail rulings");
    assert_eq!(detail["dossiers"], json!([]), "{arm}: detail dossiers");
    let detail4 = get_ok(st, o, &format!("{DOCKET}/{}", d.i4)).await;
    assert_eq!(detail4["dossiers"], json!([]), "{arm}: detail dossiers");

    let clusters = get_ok(st, o, CLUSTERS).await;
    let mut want: Vec<(String, Vec<String>)> = [d.i3, d.i4, d.i5, d.i6, d.i7]
        .iter()
        .map(|id| (s(*id), vec![s(*id)]))
        .collect();
    want.sort();
    assert_eq!(
        cluster_shape(&clusters),
        want,
        "{arm}: with no dossier every conflict item is a singleton"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_outsider_sees_items_but_no_dossier_or_ruling_under_row_security(pool: PgPool) {
    let w = world(&pool).await;
    let d = docket(&pool, &w).await;
    let st = app_role_state(&pool).await;
    outsider_sees_no_team_companions(&st, &w, &d, "application role").await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_outsider_sees_items_but_no_dossier_or_ruling_by_the_predicate_alone(pool: PgPool) {
    let w = world(&pool).await;
    let d = docket(&pool, &w).await;
    let st = predicate_only_state(&pool).await;
    outsider_sees_no_team_companions(&st, &w, &d, "predicate only").await;
}

/// Put `claim` in the review state `state` (migration 417), as a stage or a
/// decision leaves it.
async fn set_review_state(pool: &PgPool, claim: Uuid, state: &str) {
    sqlx::raw_sql(&format!(
        "SET session_replication_role = replica; \
         UPDATE claims SET candidate_state = '{state}', \
                candidate_decided_by = CASE WHEN '{state}' = 'rejected' THEN agent_id END, \
                candidate_decided_at = CASE WHEN '{state}' = 'rejected' THEN now() END, \
                candidate_reason = CASE WHEN '{state}' = 'rejected' THEN 'no' END \
          WHERE id = '{claim}'; \
         RESET session_replication_role;"
    ))
    .execute(pool)
    .await
    .expect("set the review state");
}

/// A ruling or a dossier that waits for review, or was rejected, does not
/// count: its item keeps the status it had and stays on the open list. An item
/// that is not committed is on no list, and its detail is a 404. The control
/// is the same rows committed, before and after.
#[sqlx::test(migrations = "../../migrations")]
async fn only_committed_claims_are_on_the_docket(pool: PgPool) {
    let w = world(&pool).await;
    let ruled = w.item(&pool, &["decision", "backlog"], 1, true).await;
    let ruling = w
        .ruling(
            &pool,
            Uuid::new_v4(),
            &s(ruled),
            "option-a",
            Some(w.at(10)),
            11,
            true,
        )
        .await;
    // On the docket through its dossier alone, and through its ruling alone.
    let by_dossier = w.item(&pool, &["decision"], 2, true).await;
    let dossier = w.dossier(&pool, &s(by_dossier), None, 12).await;
    let by_ruling = w.item(&pool, &["decision"], 3, true).await;
    let second = w
        .ruling(
            &pool,
            Uuid::new_v4(),
            &s(by_ruling),
            "option-b",
            Some(w.at(12)),
            13,
            true,
        )
        .await;
    let item = w.item(&pool, &["graph_conflict"], 4, true).await;
    let st = app_role_state(&pool).await;
    let m = w.member;

    let committed = |arm: &str| format!("{arm}: every row committed");
    for (state, arm) in [("candidate", "waiting"), ("rejected", "rejected")] {
        assert_eq!(
            status_ids(&st, m, "open").await,
            vec![s(item), s(by_dossier)],
            "{}",
            committed(arm)
        );
        assert_eq!(
            status_ids(&st, m, "ruled").await,
            vec![s(by_ruling), s(ruled)],
            "{}",
            committed(arm)
        );
        let clusters = get_ok(&st, m, CLUSTERS).await;
        assert!(clusters.to_string().contains(&s(item)), "{clusters}");

        for claim in [ruling, dossier, second, item] {
            set_review_state(&pool, claim, state).await;
        }
        assert_eq!(
            status_ids(&st, m, "open").await,
            vec![s(ruled)],
            "{arm}: open"
        );
        assert_eq!(
            status_ids(&st, m, "ruled").await,
            Vec::<String>::new(),
            "{arm}: ruled"
        );
        assert_eq!(
            status_ids(&st, m, "all").await,
            vec![s(ruled)],
            "{arm}: all"
        );
        let detail = get_ok(&st, m, &format!("{DOCKET}/{ruled}")).await;
        assert_eq!(detail["item"]["status"], "open", "{arm}: {detail}");
        assert_eq!(detail["item"]["ruling_count"], 0, "{arm}: {detail}");
        assert_eq!(detail["rulings"], json!([]), "{arm}: {detail}");
        for hidden in [by_dossier, by_ruling, item] {
            let (status, body) = get(&st, m, &format!("{DOCKET}/{hidden}")).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{arm}: {body}");
        }
        let clusters = get_ok(&st, m, CLUSTERS).await;
        assert!(
            !clusters.to_string().contains(&s(item)),
            "{arm}: {clusters}"
        );

        for claim in [ruling, dossier, second, item] {
            set_review_state(&pool, claim, "committed").await;
        }
    }
}
