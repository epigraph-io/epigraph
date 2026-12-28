//! `update_with_evidence` on a SEALED claim takes evidence without text (type,
//! direction, strength) and moves `truth_value` as it does on an open claim, on
//! the APPLICATION ROLE.
//!
//! * the numbers, call by call, are those of an open claim that takes the same
//!   evidence with text; no evidence row is written and the sealed row keeps
//!   its sentinel;
//! * who may is who may on an open claim of the same owner: a writer who is not
//!   the author, and an operated agent of a team its operator writes (under
//!   armed scopes, with `evidence_write` only), may; a reader is refused by
//!   name, another team gets "not found", and neither writes anything;
//! * a token without `claims:write` leaves `truth_value` alone;
//! * each field that holds text is refused with `EVS01`, by name, never
//!   repeated, and is kept in no table; a seal that commits while the call
//!   waits is seen;
//! * the BBA is retracted like any other;
//! * an open claim still needs `evidence_data`;
//! * `submit_ds_evidence` on a sealed claim takes an `evidence_type` and a
//!   `locality_tag` from their fixed lists only.
//!
//! # Verified to fail
//!
//! With `claim_is_sealed_conn` answering `Ok(false)`, the text-free calls are
//! refused and the refusals of text are the evidence guard's own, with no word
//! on how to send it. With `may_add_own_evidence` answering `Ok(true)`, the
//! armed-scope test and the reader's refusal fail.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use common::{build_scoped_test_server, first_text};
use epigraph_auth::{AuthContext, ClientType};
use epigraph_db::repos::privatization::{
    seal_content_sentinel, PrivatizationRepository, SealCommitItem,
};
use epigraph_db::Viewer;
use epigraph_mcp::errors::McpError;
use epigraph_mcp::tools::bba_retract::{retract_bba, RetractBbaParams};
use epigraph_mcp::tools::claims::update_with_evidence;
use epigraph_mcp::tools::ds::submit_ds_evidence;
use epigraph_mcp::types::{SubmitDsEvidenceParams, UpdateWithEvidenceParams};
use epigraph_mcp::EpiGraphMcpFull;
use rmcp::model::ErrorCode;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

/// A word only the refused text carries.
const WORD: &str = "tribromide";
/// The claims' authored truth: not 0.5, where the truth-value seed is vacuous.
const TRUTH: f64 = 0.7;

struct World {
    server: EpiGraphMcpFull,
    /// The stdio server's own agent, operated by `human`, a member of nothing.
    agent: Uuid,
    /// Administers `team` and authored both claims.
    human: Uuid,
    team: Uuid,
    sealed: Uuid,
    open: Uuid,
}

async fn world(pool: &PgPool) -> World {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(!bypassrls, "epigraph_app holds BYPASSRLS: vacuous");
    let url = fixture::database_url_for(pool).await;
    let scoped = epigraph_db::ScopedPool::connect_downgraded_for_tests(
        &url,
        epigraph_db::SessionGucMode::Session,
        "epigraph_app",
    )
    .await
    .expect("app-role ScopedPool");
    let server =
        build_scoped_test_server(fixture::downgraded_pool(pool, "epigraph_app").await, scoped);
    let agent = server.server_agent_id().await.expect("server agent");
    let (human, _) = fixture::seed_human_operator(pool, "sealed-evidence-human").await;
    let mut conn = pool.acquire().await.expect("acquire");
    epigraph_db::AgentRepository::link_operator(&mut conn, agent, human)
        .await
        .expect("live link");
    drop(conn);
    let team = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, 'sealed evidence team', 'did:epigraph:test-team:' || $1::text, $2, 'team')",
    )
    .bind(team)
    .bind(team.as_bytes().repeat(2))
    .execute(pool)
    .await
    .expect("seed team");
    join(pool, team, human, "admin").await;
    let sealed = claim(pool, human, team, "to be sealed").await;
    let open = claim(pool, human, team, "stays open").await;
    seal(pool, sealed, team).await;
    World {
        server,
        agent,
        human,
        team,
        sealed,
        open,
    }
}

async fn join(pool: &PgPool, group: Uuid, agent: Uuid, role: &str) {
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, $3)",
    )
    .bind(group)
    .bind(agent)
    .bind(role)
    .execute(pool)
    .await
    .expect("membership");
}

async fn claim(pool: &PgPool, author: Uuid, group: Uuid, content: &str) -> Uuid {
    let id = fixture::seed_group_claim(pool, author, group, content).await;
    sqlx::query("UPDATE claims SET truth_value = $2 WHERE id = $1")
        .bind(id)
        .bind(TRUTH)
        .execute(pool)
        .await
        .expect("truth");
    id
}

async fn seal(pool: &PgPool, claim: Uuid, group: Uuid) {
    let mut tx = pool.begin().await.expect("begin");
    seal_on(&mut tx, claim, group).await;
    tx.commit().await.expect("commit");
}

async fn seal_on(conn: &mut sqlx::PgConnection, claim: Uuid, group: Uuid) {
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT DO NOTHING",
    )
    .bind(group)
    .execute(&mut *conn)
    .await
    .expect("key epoch");
    let item = SealCommitItem {
        claim_id: claim,
        content_ct: vec![0xAA; 48],
        labels_ct: vec![0xAB; 48],
        properties_ct: vec![0xAC; 48],
        content_hash: claim.as_bytes().repeat(2),
        versions: vec![],
        evidence: vec![],
    };
    let sealed = PrivatizationRepository::seal_claims_conn(conn, group, 0, &[item], None)
        .await
        .expect("seal");
    assert_eq!(sealed, vec![claim]);
}

fn token(agent: Uuid, scopes: &[&str]) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: None,
        client_type: ClientType::Human,
        scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

const WRITES: &[&str] = &["claims:read", "claims:write", "evidence:write"];

/// Evidence without text; `extra` adds or replaces fields.
fn textless(claim: Uuid, supports: bool, strength: f64, extra: Value) -> UpdateWithEvidenceParams {
    let mut params = json!({
        "claim_id": claim.to_string(),
        "evidence_type": "empirical",
        "supports": supports,
        "strength": strength,
    });
    for (key, value) in extra.as_object().expect("fields") {
        params[key] = value.clone();
    }
    serde_json::from_value(params).expect("params")
}

async fn send(
    w: &World,
    pool: &PgPool,
    who: Uuid,
    auth: Option<&AuthContext>,
    params: UpdateWithEvidenceParams,
) -> Result<Value, McpError> {
    let viewer = Viewer::resolve(pool, who).await.expect("viewer");
    update_with_evidence(&w.server, &viewer, params, auth)
        .await
        .map(|out| first_text(&out))
}

/// `truth_value`, then the cached belief, plausibility and pignistic value.
type Belief = (f64, Option<f64>, Option<f64>, Option<f64>);

async fn belief(pool: &PgPool, claim: Uuid) -> Belief {
    sqlx::query_as(
        "SELECT truth_value, belief, plausibility, pignistic_prob FROM claims WHERE id = $1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("belief")
}

/// Evidence rows, BBAs and frame memberships of `claim`.
async fn rows(pool: &PgPool, claim: Uuid) -> (i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM evidence WHERE claim_id = $1), \
                (SELECT count(*) FROM mass_functions WHERE claim_id = $1), \
                (SELECT count(*) FROM claim_frames WHERE claim_id = $1)",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("rows")
}

async fn assert_body_sealed(pool: &PgPool, claim: Uuid) {
    let body: (String, Vec<String>, Value) =
        sqlx::query_as("SELECT content, labels, properties FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(pool)
            .await
            .expect("the claim");
    assert_eq!(body, (seal_content_sentinel(claim), vec![], json!({})));
}

fn assert_same(a: Belief, b: Belief, what: &str) {
    let flat = |x: Belief| [Some(x.0), x.1, x.2, x.3];
    for (x, y) in flat(a).into_iter().zip(flat(b)) {
        let (x, y) = (x.expect("a value"), y.expect("a value"));
        assert!((x - y).abs() < 1e-9, "{what}: {a:?} against {b:?}");
    }
}

/// The same evidence, without text on the sealed claim and with text on the
/// open one: the same numbers after every call.
async fn drive(pool: &PgPool, w: &World, who: Uuid, auth: Option<&AuthContext>) {
    let mut last = TRUTH;
    for (n, (supports, strength)) in [(true, 0.9), (false, 0.8), (false, 0.8), (true, 0.6)]
        .into_iter()
        .enumerate()
    {
        let what = format!("call {n}, supports {supports}, token {}", auth.is_some());
        let before = rows(pool, w.sealed).await;
        let said = send(
            w,
            pool,
            who,
            auth,
            textless(w.sealed, supports, strength, json!({})),
        )
        .await
        .unwrap_or_else(|e| panic!("{what}: {e:?}"));
        let text = json!({ "evidence_data": format!("measured, {what}") });
        send(
            w,
            pool,
            who,
            auth,
            textless(w.open, supports, strength, text),
        )
        .await
        .unwrap_or_else(|e| panic!("CONTROL {what}: {e:?}"));

        let now = belief(pool, w.sealed).await;
        assert_same(now, belief(pool, w.open).await, &what);
        assert!(
            (now.0 - last).abs() > 1e-6,
            "{what}: truth_value stayed {last}"
        );
        assert_eq!(said["truth_written"], json!(true), "{what}: {said}");
        assert_eq!(said["evidence_owner"], "claim_owner", "{what}: {said}");
        assert_eq!(said["evidence_id"], Value::Null, "{what}: {said}");
        assert!(
            (said["truth_after"].as_f64().expect("truth_after") - now.0).abs() < 1e-9,
            "{what}: {said}"
        );
        last = now.0;
        let after = rows(pool, w.sealed).await;
        assert_eq!(after.0, 0, "{what}: an evidence row under a seal");
        assert!(after.1 > before.1, "{what}: each call files its own BBA");
        assert_body_sealed(pool, w.sealed).await;
    }
    let cited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mass_functions WHERE claim_id = $1 AND evidence_id IS NOT NULL",
    )
    .bind(w.sealed)
    .fetch_one(pool)
    .await
    .expect("cited");
    assert_eq!(cited, 0, "no BBA cites a row that does not exist");
}

/// The author.
#[sqlx::test(migrations = "../../migrations")]
async fn the_author_moves_a_sealed_claims_truth(pool: PgPool) {
    let w = world(&pool).await;
    drive(&pool, &w, w.human, Some(&token(w.human, WRITES))).await;
}

/// A writer of the owning team who did not author the claim.
#[sqlx::test(migrations = "../../migrations")]
async fn a_colleague_moves_a_sealed_claims_truth(pool: PgPool) {
    let w = world(&pool).await;
    let (colleague, _) = fixture::seed_agent_with_group(&pool, "sealed-ev-colleague").await;
    join(&pool, w.team, colleague, "writer").await;
    drive(&pool, &w, colleague, Some(&token(colleague, WRITES))).await;
}

/// Stdio: the server's agent, which writes the team only through its operator.
#[sqlx::test(migrations = "../../migrations")]
async fn an_operated_agent_moves_a_sealed_claims_truth(pool: PgPool) {
    let w = world(&pool).await;
    drive(&pool, &w, w.agent, None).await;
}

async fn arm_scopes(pool: &PgPool) {
    sqlx::query(
        "UPDATE public.agent_scope_arming \
            SET armed = true, changed_at = now(), changed_by = session_user, reason = 'test' \
          WHERE singleton",
    )
    .execute(pool)
    .await
    .expect("arm");
}

async fn declare_scope(pool: &PgPool, agent: Uuid, group: Uuid, class: &str) {
    let mut maintenance = pool.acquire().await.expect("acquire");
    sqlx::query("SET SESSION AUTHORIZATION epigraph_maintenance")
        .execute(&mut *maintenance)
        .await
        .expect("as maintenance");
    sqlx::query("SELECT public.epigraph_agent_scope_grant($1, $2, $3, 'test', NULL, NULL, NULL)")
        .bind(agent)
        .bind(group)
        .bind(class)
        .execute(&mut *maintenance)
        .await
        .expect("declare");
    sqlx::query("RESET SESSION AUTHORIZATION")
        .execute(&mut *maintenance)
        .await
        .expect("reset");
}

/// Armed declared scopes: for every set of declarations an agent gets the same
/// answer on the sealed claim as on the open one. `classes` are declared one
/// after the other; `allowed` is how many the open claim asks for, the CONTROL
/// that the comparison meets both answers.
async fn compare_armed_scopes(pool: &PgPool, member: bool, classes: [&str; 2], allowed: usize) {
    let w = world(pool).await;
    if member {
        join(pool, w.team, w.agent, "writer").await;
    }
    arm_scopes(pool).await;
    for declared in 0..=classes.len() {
        if declared > 0 {
            declare_scope(pool, w.agent, w.team, classes[declared - 1]).await;
        }
        let what = format!("member {member}, declared {:?}", &classes[..declared]);
        let before = (belief(pool, w.sealed).await, rows(pool, w.sealed).await);
        let text = json!({ "evidence_data": format!("measured, {what}") });
        let open = send(&w, pool, w.agent, None, textless(w.open, true, 0.9, text)).await;
        let params = textless(w.sealed, true, 0.9, json!({}));
        let sealed = send(&w, pool, w.agent, None, params).await;
        assert_eq!(
            open.is_ok(),
            declared >= allowed,
            "CONTROL {what}: {open:?}"
        );
        let refusal = |out: &Result<Value, McpError>| {
            out.as_ref()
                .err()
                .map(|e| (e.code, e.message.to_string(), e.data.clone()))
        };
        assert_eq!(refusal(&sealed), refusal(&open), "{what}");
        if sealed.is_err() {
            assert_eq!(
                (belief(pool, w.sealed).await, rows(pool, w.sealed).await),
                before,
                "{what}"
            );
        }
        assert_same(
            belief_or_zero(pool, w.sealed).await,
            belief_or_zero(pool, w.open).await,
            &what,
        );
    }
}

/// [`belief`] of a claim that may have none yet.
async fn belief_or_zero(pool: &PgPool, claim: Uuid) -> Belief {
    let b = belief(pool, claim).await;
    let some = |v: Option<f64>| Some(v.unwrap_or(0.0));
    (b.0, some(b.1), some(b.2), some(b.3))
}

/// An agent that writes the team itself.
#[sqlx::test(migrations = "../../migrations")]
async fn armed_scopes_ask_a_member_the_same_evidence_write_first(pool: PgPool) {
    compare_armed_scopes(&pool, true, ["evidence_write", "edge_write"], 2).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn armed_scopes_ask_a_member_the_same_edge_write_first(pool: PgPool) {
    compare_armed_scopes(&pool, true, ["edge_write", "evidence_write"], 2).await;
}

/// An agent that writes the team through its operator only.
#[sqlx::test(migrations = "../../migrations")]
async fn armed_scopes_ask_an_operated_agent_the_same_evidence_write_first(pool: PgPool) {
    compare_armed_scopes(&pool, false, ["evidence_write", "edge_write"], 2).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn armed_scopes_ask_an_operated_agent_the_same_edge_write_first(pool: PgPool) {
    compare_armed_scopes(&pool, false, ["edge_write", "evidence_write"], 2).await;
}

/// A reader of the team is refused by name, with text or without; another
/// team's writer is told what it is told of any claim it cannot read.
#[sqlx::test(migrations = "../../migrations")]
async fn nobody_else_moves_a_sealed_claims_truth(pool: PgPool) {
    let w = world(&pool).await;
    let (reader, _) = fixture::seed_agent_with_group(&pool, "sealed-ev-reader").await;
    join(&pool, w.team, reader, "reader").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "sealed-ev-stranger").await;
    let before = (belief(&pool, w.sealed).await, rows(&pool, w.sealed).await);
    for text in [json!({}), json!({ "evidence_data": WORD })] {
        let params = || textless(w.sealed, false, 0.9, text.clone());
        let auth = token(reader, WRITES);
        let err = send(&w, &pool, reader, Some(&auth), params())
            .await
            .expect_err("a reader");
        assert_eq!(err.code, ErrorCode::INVALID_REQUEST, "{err:?}");
        assert_eq!(err.data.as_ref().expect("data")["error"], "not_writer");

        let auth = token(stranger, WRITES);
        let err = send(&w, &pool, stranger, Some(&auth), params())
            .await
            .expect_err("a stranger");
        assert_eq!(err.code, ErrorCode::INVALID_PARAMS, "{err:?}");
        assert_eq!(err.message, format!("claim {} not found", w.sealed));
        assert_eq!(
            (belief(&pool, w.sealed).await, rows(&pool, w.sealed).await),
            before
        );
    }
}

/// `claims:write` is what writes `truth_value`, sealed or not.
#[sqlx::test(migrations = "../../migrations")]
async fn a_token_without_claims_write_leaves_the_truth(pool: PgPool) {
    let w = world(&pool).await;
    let auth = token(w.human, &["claims:read", "evidence:write"]);
    let params = textless(w.sealed, true, 0.9, json!({}));
    let said = send(&w, &pool, w.human, Some(&auth), params)
        .await
        .expect("the evidence lands");
    assert_eq!(said["truth_written"], json!(false), "{said}");
    let warning = said["warning"].as_str().expect("warned");
    assert!(warning.contains("would count a second time"), "{warning}");
    assert!(!warning.contains("refused as a repeat"), "{warning}");
    let now = belief(&pool, w.sealed).await;
    assert!((now.0 - TRUTH).abs() < 1e-9 && now.3.is_some(), "{now:?}");
}

async fn tables_with_word(pool: &PgPool) -> Vec<String> {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
          WHERE n.nspname = 'public' AND c.relkind = 'r' ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("tables");
    assert!(tables.len() > 50, "PREMISE: {tables:?}");
    let mut found = Vec::new();
    for table in tables {
        let hit: bool = sqlx::query_scalar(&format!(
            "SELECT EXISTS (SELECT 1 FROM public.\"{table}\" t \
                             WHERE to_jsonb(t)::text LIKE '%' || $1 || '%')"
        ))
        .bind(WORD)
        .fetch_one(pool)
        .await
        .expect("search");
        if hit {
            found.push(table);
        }
    }
    found
}

/// Every string a caller can send, one at a time.
#[sqlx::test(migrations = "../../migrations")]
async fn no_text_reaches_a_sealed_claim(pool: PgPool) {
    let w = world(&pool).await;
    let auth = token(w.human, WRITES);
    let before = (belief(&pool, w.sealed).await, rows(&pool, w.sealed).await);
    for (field, value) in [
        ("evidence_data", json!(WORD)),
        ("source_url", json!(format!("https://example.org/{WORD}"))),
        ("labels", json!([WORD])),
        ("evidence_type", json!(WORD)),
    ] {
        let params = textless(w.sealed, true, 0.9, json!({ field: value }));
        let err = send(&w, &pool, w.human, Some(&auth), params)
            .await
            .expect_err(field);
        if field == "evidence_type" {
            assert_eq!(err.code, ErrorCode::INVALID_PARAMS, "{err:?}");
        } else {
            assert_eq!(err.code, ErrorCode::INVALID_REQUEST, "{field}: {err:?}");
            assert_eq!(
                err.data,
                Some(json!({ "kind": "conflict", "code": "EVS01" })),
                "{field}: {err:?}"
            );
            for part in [
                format!("Send it again without {field}: ").as_str(),
                "evidence_type, supports and strength are enough",
            ] {
                assert!(err.message.contains(part), "{field}: {err:?}");
            }
            assert!(!err.message.contains(WORD), "{field}: {err:?}");
        }
        assert_eq!(
            tables_with_word(&pool).await,
            Vec::<String>::new(),
            "{field}"
        );
        assert_eq!(
            (belief(&pool, w.sealed).await, rows(&pool, w.sealed).await),
            before,
            "{field}"
        );
        assert_body_sealed(&pool, w.sealed).await;
    }
    let params = textless(w.open, true, 0.9, json!({ "evidence_data": WORD }));
    send(&w, &pool, w.human, Some(&auth), params)
        .await
        .expect("CONTROL: an open claim keeps it");
    assert!(tables_with_word(&pool)
        .await
        .contains(&"evidence".to_string()));
}

/// A seal that commits while the call waits for the claim is seen by it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_that_commits_first_is_seen(pool: PgPool) {
    let w = world(&pool).await;
    let auth = token(w.human, WRITES);
    let mut tx = pool.begin().await.expect("begin");
    seal_on(&mut tx, w.open, w.team).await;
    let params = textless(w.open, true, 0.9, json!({ "evidence_data": WORD }));
    let call = send(&w, &pool, w.human, Some(&auth), params);
    let commit = async {
        for _ in 0..200 {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                  WHERE datname = current_database() AND wait_event_type = 'Lock')",
            )
            .fetch_one(&pool)
            .await
            .expect("activity");
            if waiting {
                tx.commit().await.expect("commit the seal");
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("PREMISE: the call never waited for the seal");
    };
    let (out, ()) = tokio::join!(call, commit);
    let err = out.expect_err("the claim is sealed by then");
    assert_eq!(err.data.as_ref().expect("data")["code"], "EVS01", "{err:?}");
    assert!(err.message.contains("without evidence_data"), "{err:?}");
    assert_eq!(tables_with_word(&pool).await, Vec::<String>::new());
}

/// `mass_function_id` undoes one text-free submission.
#[sqlx::test(migrations = "../../migrations")]
async fn evidence_without_text_is_retracted_by_its_bba(pool: PgPool) {
    let w = world(&pool).await;
    let auth = token(w.human, WRITES);
    let refute = || textless(w.sealed, false, 0.8, json!({}));
    send(&w, &pool, w.human, Some(&auth), refute())
        .await
        .expect("first");
    let first = belief(&pool, w.sealed).await;
    let said = send(&w, &pool, w.human, Some(&auth), refute())
        .await
        .expect("second");
    assert_ne!(belief(&pool, w.sealed).await.3, first.3, "counted again");
    let viewer = Viewer::resolve(&pool, w.human).await.expect("viewer");
    let params: RetractBbaParams = serde_json::from_value(json!({
        "mass_function_id": said["mass_function_id"],
        "reason": "sent twice",
    }))
    .expect("params");
    retract_bba(&w.server, &viewer, params, Some(&auth))
        .await
        .expect("retract");
    let back = belief(&pool, w.sealed).await;
    assert!(
        (back.3.expect("betp") - first.3.expect("betp")).abs() < 1e-9,
        "{back:?} against {first:?}"
    );
}

/// `submit_ds_evidence` stores both strings readable beside the claim.
#[sqlx::test(migrations = "../../migrations")]
async fn a_submitted_bba_on_a_sealed_claim_carries_no_word(pool: PgPool) {
    let w = world(&pool).await;
    let auth = token(w.human, WRITES);
    let viewer = Viewer::resolve(&pool, w.human).await.expect("viewer");
    let frame: Uuid = sqlx::query_scalar("SELECT id FROM frames WHERE name = 'binary_truth'")
        .fetch_optional(&pool)
        .await
        .expect("frames")
        .unwrap_or_else(Uuid::new_v4);
    sqlx::query(
        "INSERT INTO frames (id, name, hypotheses) \
         VALUES ($1, 'binary_truth', ARRAY['TRUE','FALSE']::text[]) ON CONFLICT DO NOTHING",
    )
    .bind(frame)
    .execute(&pool)
    .await
    .expect("the binary frame");
    let submit = |claim: Uuid, kind: &str, tag: &str| {
        let params: SubmitDsEvidenceParams = serde_json::from_value(json!({
            "claim_id": claim.to_string(),
            "frame_id": frame.to_string(),
            "hypothesis_index": 0,
            "masses": { "0": 0.6, "0,1": 0.4 },
            "evidence_type": kind,
            "locality_tag": tag,
        }))
        .expect("params");
        submit_ds_evidence(&w.server, &viewer, params, Some(&auth))
    };
    let before = rows(&pool, w.sealed).await;
    for (kind, tag, field) in [
        (WORD, "cross", "evidence_type"),
        ("empirical", WORD, "locality_tag"),
        ("empirical", "intra tribromide", "locality_tag"),
    ] {
        let err = submit(w.sealed, kind, tag)
            .await
            .expect_err("a word of the caller's own");
        assert_eq!(err.code, ErrorCode::INVALID_REQUEST, "{err:?}");
        assert_eq!(err.data.as_ref().expect("data")["code"], "claim_sealed");
        assert!(
            err.message
                .contains(&format!("{field} must be a listed value")),
            "{err:?}"
        );
        // The words that are on no calibration table are named too.
        for listed in [
            "supports",
            "corroborates",
            "refutes",
            "supersedes",
            "derived_support",
            "derived_refute",
            "derived_supersession",
        ] {
            assert!(err.message.contains(listed), "{listed}: {err:?}");
        }
        assert!(!err.message.contains(WORD), "{err:?}");
        assert_eq!(rows(&pool, w.sealed).await, before);
        assert_eq!(tables_with_word(&pool).await, Vec::<String>::new());
    }
    submit(w.sealed, "empirical", "intra_self_cite")
        .await
        .expect("listed values");
    submit(w.open, WORD, WORD)
        .await
        .expect("CONTROL: an open claim keeps any key");
    assert_eq!(tables_with_word(&pool).await, vec!["mass_functions"]);
}

/// Text stays required where there is no seal.
#[sqlx::test(migrations = "../../migrations")]
async fn an_open_claim_still_needs_evidence_data(pool: PgPool) {
    let w = world(&pool).await;
    let auth = token(w.human, WRITES);
    let before = (belief(&pool, w.open).await, rows(&pool, w.open).await);
    for extra in [json!({}), json!({ "evidence_data": "  " })] {
        let params = textless(w.open, true, 0.9, extra);
        let err = send(&w, &pool, w.human, Some(&auth), params)
            .await
            .expect_err("no text on an open claim");
        assert_eq!(err.code, ErrorCode::INVALID_PARAMS, "{err:?}");
        assert!(err.message.contains("evidence_data is required"), "{err:?}");
        assert_eq!(
            (belief(&pool, w.open).await, rows(&pool, w.open).await),
            before
        );
    }
}
