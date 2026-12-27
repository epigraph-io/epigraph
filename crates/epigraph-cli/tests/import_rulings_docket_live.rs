//! `import_rulings_docket` against the REAL rulings API (backlog e1223f7a):
//! the router served over HTTP on the application role (`epigraph_app`) with
//! the API edge signer, as `bin/server.rs` builds it, on a `#[sqlx::test]`
//! database migrated from empty. The wiremock tests in
//! `import_rulings_docket.rs` pin the importer's requests; these pin that its
//! `--check-items` comparison agrees with what the server really stores, so
//! the two cannot drift apart unnoticed.
//!
//! Every text here is synthetic.
#![cfg(feature = "db")]

#[path = "viewer_fixture.rs"]
mod fixture;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use epigraph_api::edge_signer::{self, ApiEdgeSigner};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_crypto::AgentSigner;
use epigraph_db::{ScopedPool, SessionGucMode};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

const BIN: &str = env!("CARGO_BIN_EXE_import_rulings_docket");
const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/rulings_docket_synthetic.json"
);

/// Serve the router on the app role with a fresh API signing key; returns the
/// address and the token issuer.
async fn spawn(pool: &PgPool) -> (SocketAddr, Arc<epigraph_auth::JwtConfig>) {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let raw = fixture::downgraded_pool(pool, "epigraph_app").await;
    let signer = AgentSigner::generate();
    let signer_id = edge_signer::resolve_signer_agent(pool, &signer)
        .await
        .expect("resolve the API signer agent");
    let mut state = AppState::with_db(raw, ApiConfig::default())
        .with_dev_jwt_fallback()
        .with_edge_signer(Some(Arc::new(ApiEdgeSigner::new(signer, signer_id))));
    state.scoped = Some(scoped);
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    let jwt = state.jwt_config.clone();
    let app = epigraph_api::routes::create_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .await
            .unwrap();
    });
    (addr, jwt)
}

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

async fn add_member(pool: &PgPool, group: Uuid, agent: Uuid, role: &str) {
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, $3)",
    )
    .bind(group)
    .bind(agent)
    .bind(role)
    .execute(pool)
    .await
    .expect("seed membership");
}

async fn docket_item(pool: &PgPool, agent: Uuid, content: &str) -> Uuid {
    let item = fixture::seed_public_claim(pool, agent, content).await;
    sqlx::query("UPDATE claims SET labels = ARRAY['decision', 'backlog'] WHERE id = $1")
        .bind(item)
        .execute(pool)
        .await
        .expect("label the item");
    item
}

/// `person`'s own token (a human client's), which reads and writes claims: the
/// ruling route takes no other kind.
fn token_file(jwt: &epigraph_auth::JwtConfig, person: Uuid) -> PathBuf {
    let (token, _) = jwt
        .issue_access_token(
            Uuid::new_v4(),
            vec!["claims:read".into(), "claims:write".into()],
            "human",
            None,
            Some(person),
            chrono::Duration::minutes(30),
            epigraph_auth::AccessTokenBinding::NONE,
        )
        .expect("mint");
    let p = scratch().join("token");
    std::fs::write(&p, format!("{token}\n")).expect("write token file");
    p
}

fn scratch() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "import_rulings_docket_live-{}",
        Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// Runs the binary with ONLY `PATH`, from a directory with no `.env` above.
async fn run(addr: SocketAddr, file: &Path, group: Uuid, token: &Path, extra: &[&str]) -> Run {
    let mut cmd = tokio::process::Command::new(BIN);
    cmd.env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .arg("--file")
        .arg(file)
        .arg("--api-url")
        .arg(format!("http://{addr}"))
        .arg("--group-id")
        .arg(group.to_string())
        .arg("--token-file")
        .arg(token)
        .args(extra)
        .current_dir(std::env::temp_dir())
        .kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(120), cmd.output())
        .await
        .expect("the run finished within 120 s")
        .expect("run the binary");
    Run {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// The synthetic fixture's two dossiers and first two rulings, moved onto
/// `items`; the first ruling also names an option label and `legacy`.
fn export(items: [Uuid; 2], legacy: Uuid) -> PathBuf {
    let mut fx: Value =
        serde_json::from_str(&std::fs::read_to_string(FIXTURE).expect("read fixture"))
            .expect("fixture is JSON");
    let dossiers = fx["dossiers"].as_array_mut().expect("dossiers");
    dossiers.truncate(2);
    for (row, item) in dossiers.iter_mut().zip(items) {
        row["item_id"] = json!(item);
    }
    let rulings = fx["rulings"].as_array_mut().expect("rulings");
    rulings.truncate(2);
    for (row, item) in rulings.iter_mut().zip(items) {
        row["item_id"] = json!(item);
    }
    rulings[0]["option_label"] = json!("Paint them teal");
    rulings[0]["legacy_claim_ids"] = json!([legacy]);
    let p = scratch().join("export.json");
    std::fs::write(&p, fx.to_string()).expect("write export");
    p
}

/// Import, then `--check-items` with the same token, against the real
/// server: every row reads back as already present and the check exits 0
/// (the importer's comparison matches what the server stores, dossier shapes
/// with and without a recommendation and cluster included), and the ruling's
/// option label and legacy link are stored. With ANOTHER writer of the same
/// team, the rulings are not present (a run would write second copies under
/// that token) and the check exits 1; the dossiers still read as present (the
/// docket read names no dossier author: the documented blind spot).
#[sqlx::test(migrations = "../../migrations")]
async fn an_import_then_check_items_finds_every_row_present_and_another_author_flagged(
    pool: PgPool,
) {
    let (addr, jwt) = spawn(&pool).await;
    let t = team(&pool, "rul-live-team").await;
    let (alice, _) = fixture::seed_human_operator(&pool, "rul-live-alice").await;
    let (carol, _) = fixture::seed_human_operator(&pool, "rul-live-carol").await;
    add_member(&pool, t, alice, "writer").await;
    add_member(&pool, t, carol, "writer").await;
    let items = [
        docket_item(&pool, carol, "rul live synthetic item one").await,
        docket_item(&pool, carol, "rul live synthetic item two").await,
    ];
    let legacy = fixture::seed_public_claim(&pool, carol, "rul live synthetic legacy").await;
    let file = export(items, legacy);
    let alice_token = token_file(&jwt, alice);

    let imported = run(addr, &file, t, &alice_token, &[]).await;
    assert_eq!(
        imported.code,
        Some(0),
        "{}\n{}",
        imported.stdout,
        imported.stderr
    );

    let (ruling, label): (Uuid, Option<String>) = sqlx::query_as(
        "SELECT id, properties->'ruling'->>'option_label' FROM claims \
          WHERE 'operator-ruling' = ANY(labels) AND properties->'ruling'->>'item_id' = $1",
    )
    .bind(items[0].to_string())
    .fetch_one(&pool)
    .await
    .expect("the first item's ruling");
    assert_eq!(label.as_deref(), Some("Paint them teal"));
    let links: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges \
          WHERE source_id = $1 AND target_id = $2 AND relationship = 'derived_from'",
    )
    .bind(legacy)
    .bind(ruling)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(links, 1, "legacy -derived_from-> ruling");

    let check = run(addr, &file, t, &alice_token, &["--check-items"]).await;
    assert_eq!(check.code, Some(0), "{}\n{}", check.stdout, check.stderr);
    for line in [
        "items: 2 checked, 2 docket items, 0 unreadable, 0 not docket items, 0 failed",
        "dossiers: 0 new, 2 already present, 0 onto another dossier, 0 would be refused, 0 failed",
        "rulings: 0 new, 2 already present, 0 onto another ruling, 0 would be refused, 0 failed",
    ] {
        assert!(
            check.stdout.contains(line),
            "stdout lacks {line:?}: {}",
            check.stdout
        );
    }

    let carol_token = token_file(&jwt, carol);
    let check = run(addr, &file, t, &carol_token, &["--check-items"]).await;
    assert_eq!(check.code, Some(1), "{}\n{}", check.stdout, check.stderr);
    assert!(
        check.stdout.contains(
            "rulings: 0 new, 0 already present, 2 onto another ruling, 0 would be refused, 0 failed"
        ),
        "{}",
        check.stdout
    );
    assert!(
        check.stdout.contains("dossiers: 0 new, 2 already present"),
        "{}",
        check.stdout
    );
    assert!(check.stderr.contains(&format!(
        "rulings[0] item {}: the item holds this ruling under another author",
        items[0]
    )));
}
