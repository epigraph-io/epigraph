//! `epigraph-operator reown-oauth-clients` (backlog be024524), driven through
//! the real binary against a `#[sqlx::test]` database migrated 001 -> head, as
//! a real NOSUPERUSER maintenance login, and checked against the real
//! `/oauth/token` endpoint.
//!
//! What is pinned: the dry run prints old and new owner and what happens to
//! live tokens, and writes nothing; `--apply` needs the dry run's count and a
//! new manifest, changes exactly the listed clients and writes one audit row;
//! a token minted before the apply still carries the old owner, one minted
//! after carries the new one, and no refresh chain is revoked; one listed id
//! that breaks a rule stops the whole run; the owner must be another, active
//! client; the reversal restores exactly the recorded owners, holds a client
//! whose owner changed since or whose old owner is no longer active, and a
//! repeat changes nothing; a login outside `epigraph_maintenance` is refused.
//! Also: an owner changed since the dry run, or an owner being changed during
//! the run, stops the apply; no run closes an ownership cycle; each client's
//! origin is printed, and docs/deploy.md's selection query runs and agrees; a
//! `client_id` cannot forge a report line.

mod viewer_fixture;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use ed25519_dalek::{Signer, SigningKey};
use epigraph_api::{create_router, ApiConfig, AppState};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::path::{Path, PathBuf};
use std::process::Command;
use tower::ServiceExt;
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-operator");
const DSN_ENV: &str = "EPIGRAPH_OPERATOR_MAINTENANCE_DSN";

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Run {
    fn show(&self) -> String {
        format!(
            "exit={}\n--- stdout\n{}\n--- stderr\n{}",
            self.code, self.stdout, self.stderr
        )
    }

    /// Exit `code`, with every one of `said` in the output.
    #[track_caller]
    fn expect(&self, code: i32, said: &[&str]) {
        assert_eq!(self.code, code, "{}", self.show());
        for s in said {
            assert!(
                self.stdout.contains(s) || self.stderr.contains(s),
                "{s:?} not in {}",
                self.show()
            );
        }
    }
}

/// A login, a scratch directory, and the verb.
struct Bench {
    role: String,
    dsn: String,
    dir: PathBuf,
}

impl Bench {
    /// A fresh NOSUPERUSER login, in `epigraph_maintenance` when `member`.
    async fn new(pool: &PgPool, member: bool) -> Self {
        let url = fixture::database_url_for(pool).await;
        let role = format!("reown_clients_{}", Uuid::new_v4().simple());
        let of = if member {
            " IN ROLE epigraph_maintenance"
        } else {
            ""
        };
        sqlx::query(&format!(
            "CREATE ROLE {role} LOGIN PASSWORD 'probe-only' NOSUPERUSER{of}"
        ))
        .execute(pool)
        .await
        .expect("create role");
        let (scheme, rest) = url.split_once("://").expect("scheme");
        let (_, host) = rest.split_once('@').expect("credentials");
        let dir = std::env::temp_dir().join(&role);
        std::fs::create_dir(&dir).expect("scratch directory");
        Self {
            dsn: format!("{scheme}://{role}:probe-only@{host}"),
            role,
            dir,
        }
    }

    fn verb(&self, args: &[&str]) -> Run {
        let out = Command::new(BIN)
            .arg("reown-oauth-clients")
            .args(["--reason", "ownership review"])
            .args(args)
            .env("RUST_LOG", "warn")
            .env_remove("DATABASE_URL")
            .env_remove("MAINTENANCE_DATABASE_URL")
            .env(DSN_ENV, &self.dsn)
            .output()
            .expect("spawn epigraph-operator");
        Run {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    fn list(&self, clients: &[Uuid]) -> String {
        let p = self.dir.join(format!("{}.txt", Uuid::new_v4()));
        let text: String = clients.iter().map(|c| format!("{c}\n")).collect();
        std::fs::write(&p, format!("# clients\n{text}")).expect("list");
        p.display().to_string()
    }

    fn reown(&self, clients: &[Uuid], owner: Uuid, extra: &[&str]) -> Run {
        let (list, owner) = (self.list(clients), owner.to_string());
        let mut args = vec!["--clients-file", &list, "--owner", &owner];
        args.extend(extra);
        self.verb(&args)
    }

    /// The digest a dry run prints.
    fn plan(&self, clients: &[Uuid], owner: Uuid) -> String {
        let r = self.reown(clients, owner, &[]);
        r.expect(0, &["--confirm-plan "]);
        let (_, d) = r.stdout.split_once("--confirm-plan ").expect("digest");
        d.split_whitespace().next().expect("digest").to_string()
    }

    /// `--apply` with this count and digest: the run and its manifest path.
    fn apply(&self, clients: &[Uuid], owner: Uuid, count: &str, plan: &str) -> (Run, String) {
        let m = self.manifest();
        let r = self.reown(
            clients,
            owner,
            &[
                "--apply",
                "--confirm-count",
                count,
                "--confirm-plan",
                plan,
                "--manifest-out",
                &m,
            ],
        );
        (r, m)
    }

    /// An applied run that must succeed; returns its manifest.
    fn applied(&self, clients: &[Uuid], owner: Uuid) -> String {
        let (r, m) = self.apply(
            clients,
            owner,
            &clients.len().to_string(),
            &self.plan(clients, owner),
        );
        r.expect(0, &["APPLIED: reown-oauth-clients"]);
        m
    }

    fn manifest(&self) -> String {
        let p = self.dir.join(format!("{}.jsonl", Uuid::new_v4()));
        p.display().to_string()
    }

    async fn done(self, pool: &PgPool) {
        let _ = std::fs::remove_dir_all(&self.dir);
        sqlx::query(&format!("DROP ROLE {}", self.role))
            .execute(pool)
            .await
            .expect("drop role");
    }
}

/// A client of `kind` at `status`, not an agent: its row id.
async fn owner_client(pool: &PgPool, kind: &str, status: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, legal_entity_name, \
                                    legal_contact_email) \
         VALUES ($1, 'an owner', $2, ARRAY['claims:read'], ARRAY['claims:read'], $3, \
                 'Fixture Org', 'fixture@example.invalid') RETURNING id",
    )
    .bind(format!("owner-{}", Uuid::new_v4()))
    .bind(kind)
    .bind(status)
    .fetch_one(pool)
    .await
    .expect("owner client")
}

struct Agent {
    id: Uuid,
    client_id: String,
    key: SigningKey,
}

/// An agent client owned by `owner`, at `status`, with one live refresh chain.
async fn agent_client(pool: &PgPool, owner: Uuid, status: &str) -> Agent {
    let key = SigningKey::from_bytes(blake3::hash(Uuid::new_v4().as_bytes()).as_bytes());
    let client_id = hex::encode(key.verifying_key().to_bytes());
    let id = agent_row(pool, owner, status, &client_id, Some("ed25519")).await;
    Agent { id, client_id, key }
}

/// An agent client row linking an agent of `kind`, or none (a self-registered
/// client that has minted nothing), with one live refresh chain: its row id.
async fn agent_row(
    pool: &PgPool,
    owner: Uuid,
    status: &str,
    client_id: &str,
    kind: Option<&str>,
) -> Uuid {
    let agent = kind.map(|_| Uuid::new_v4());
    if let (Some(agent), Some(kind)) = (agent, kind) {
        let public_key = hex::decode(client_id).unwrap_or_else(|_| agent.as_bytes().repeat(2));
        sqlx::query(
            "INSERT INTO agents (id, public_key, agent_type, key_kind) \
             VALUES ($1, $2, 'system', $3)",
        )
        .bind(agent)
        .bind(public_key)
        .bind(kind)
        .execute(pool)
        .await
        .expect("agent row");
    }
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, agent_id, owner_id) \
         VALUES ($1, 'an agent', 'agent', ARRAY['claims:read'], ARRAY['claims:read'], $2, $3, \
                 $4) RETURNING id",
    )
    .bind(client_id)
    .bind(status)
    .bind(agent)
    .bind(owner)
    .fetch_one(pool)
    .await
    .expect("agent client");
    sqlx::query(
        "INSERT INTO refresh_tokens (token_hash, client_id, scopes, expires_at) \
         VALUES ($1, $2, ARRAY['claims:read'], now() + interval '1 day')",
    )
    .bind(blake3::hash(id.as_bytes()).as_bytes().as_slice())
    .bind(id)
    .execute(pool)
    .await
    .expect("a live chain");
    id
}

/// Mint an access token for the agent through `/oauth/token`.
async fn mint(state: &AppState, a: &Agent) -> String {
    let ts = u64::try_from(chrono::Utc::now().timestamp()).expect("clock");
    let mut msg = ts.to_be_bytes().to_vec();
    msg.extend_from_slice(Uuid::new_v4().as_bytes());
    let sig = a.key.sign(&msg);
    msg.extend_from_slice(&sig.to_bytes());
    let body = json!({
        "grant_type": "client_credentials",
        "client_id": a.client_id,
        "client_assertion_type": "urn:epigraph:ed25519",
        "client_assertion":
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, msg),
    });
    let resp = create_router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth/token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    let v: Value = serde_json::from_slice(&bytes).expect("json");
    v["access_token"]
        .as_str()
        .expect("access_token")
        .to_string()
}

/// The owner a token carries, if the server still accepts it.
fn owner_in(state: &AppState, token: &str) -> Option<Uuid> {
    state
        .jwt_config
        .validate_token(token)
        .expect("a live token")
        .owner_id
}

async fn owner_of(pool: &PgPool, client: Uuid) -> Option<Uuid> {
    sqlx::query_scalar("SELECT owner_id FROM oauth_clients WHERE id = $1")
        .bind(client)
        .fetch_one(pool)
        .await
        .expect("owner_id")
}

async fn set_status(pool: &PgPool, client: Uuid, status: &str) {
    sqlx::query("UPDATE oauth_clients SET status = $2 WHERE id = $1")
        .bind(client)
        .bind(status)
        .execute(pool)
        .await
        .expect("set status");
}

/// `(audit details of both events, oldest first, live refresh chains)`.
async fn trail(pool: &PgPool) -> (Vec<(String, Value)>, i64) {
    let rows = sqlx::query_as(
        "SELECT event_type::text, details FROM security_events \
          WHERE event_type IN ('oauth.client_owners_changed', 'oauth.client_owners_restored') \
          ORDER BY created_at, id",
    )
    .fetch_all(pool)
    .await
    .expect("audit rows");
    let live = sqlx::query_scalar("SELECT count(*) FROM refresh_tokens WHERE revoked_at IS NULL")
        .fetch_one(pool)
        .await
        .expect("live chains");
    (rows, live)
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_run_names_the_new_owner_and_its_manifest_restores_the_old(pool: PgPool) {
    let old = owner_client(&pool, "human", "active").await;
    let new = owner_client(&pool, "human", "active").await;
    let a = agent_client(&pool, old, "active").await;
    let b = agent_row(&pool, old, "active", "a self-registered one", None).await;
    let mine = agent_client(&pool, new, "active").await;
    let unlisted = agent_client(&pool, old, "active").await;
    let state = AppState::with_db(pool.clone(), ApiConfig::default()).with_dev_jwt_fallback();
    let before = mint(&state, &a).await;
    assert_eq!(owner_in(&state, &before), Some(old), "CALIBRATION");
    let bench = Bench::new(&pool, true).await;
    let listed = [a.id, b, mine.id];

    // The dry run says what would change and what a live token does.
    bench.reown(&listed, new, &[]).expect(
        0,
        &[
            "DRY RUN: reown-oauth-clients: 2 client(s) to change (1 self-registered, 1 created \
             with an owner), 1 unchanged, 0 refused",
            &format!("NEW-OWNER\t{new}"),
            &format!("OLD-OWNER\t{old}"),
            "2 listed client(s)",
            &format!("owner {old} -> {new}"),
            &format!("UNCHANGED\t{}", mine.id),
            "nothing is revoked",
            "at most 15 minutes",
            "a token exchanged from it",
            "/oauth/revoke",
            "--confirm-count 2",
        ],
    );
    assert_eq!(owner_of(&pool, a.id).await, Some(old), "dry run");
    assert_eq!(trail(&pool).await, (vec![], 4), "dry run");

    // An apply without its guards, or with a wrong count, writes nothing.
    let plan = bench.plan(&listed, new);
    let m = bench.manifest();
    let (count, digest) = (["--confirm-count", "2"], ["--confirm-plan", plan.as_str()]);
    let out = ["--manifest-out", m.as_str()];
    for (extra, why) in [
        ([digest, out].concat(), "--confirm-count"),
        ([count, out].concat(), "--confirm-plan"),
        ([count, digest].concat(), "--manifest-out"),
    ] {
        bench
            .reown(&listed, new, &[vec!["--apply"], extra].concat())
            .expect(1, &[why]);
    }
    let (r, m) = bench.apply(&listed, new, "3", &plan);
    r.expect(1, &["does not match the 2 client(s)"]);
    assert_eq!(owner_of(&pool, a.id).await, Some(old), "guards");
    assert!(!Path::new(&m).exists(), "no manifest for a refused apply");

    let (r, m) = bench.apply(&listed, new, "2", &plan);
    r.expect(0, &["APPLIED: reown-oauth-clients: 2 client(s)"]);
    for c in listed {
        assert_eq!(owner_of(&pool, c).await, Some(new));
    }
    assert_eq!(owner_of(&pool, unlisted.id).await, Some(old), "unlisted");
    let (rows, live) = trail(&pool).await;
    assert_eq!(live, 4, "no refresh chain is revoked");
    assert_eq!(rows.len(), 1, "one audit row per run: {rows:?}");
    let d = &rows[0].1;
    assert_eq!(rows[0].0, "oauth.client_owners_changed");
    assert_eq!(d["reverses"], Value::Null);
    assert_eq!(d["count"], 2);
    assert_eq!(d["reason"], "ownership review");
    assert_eq!(d["operator"]["session_user"], json!(bench.role));
    for c in d["clients"].as_array().expect("clients") {
        assert_eq!(
            (&c["owner_before"], &c["owner_after"]),
            (&json!(old), &json!(new))
        );
    }

    // The token minted before keeps the old owner; one minted now has the new.
    assert_eq!(owner_in(&state, &before), Some(old));
    let after = mint(&state, &a).await;
    assert_eq!(owner_in(&state, &after), Some(new));

    // The manifest is never overwritten.
    bench
        .reown(
            &[unlisted.id],
            new,
            &[
                "--apply",
                "--confirm-count",
                "1",
                "--confirm-plan",
                &bench.plan(&[unlisted.id], new),
                "--manifest-out",
                &m,
            ],
        )
        .expect(1, &["never overwritten"]);

    // The reversal: dry run, apply, repeat. A client revoked since gets its
    // recorded owner back, and the output says it is revoked.
    set_status(&pool, b, "revoked").await;
    let undo = ["--reverse", "--manifest", m.as_str()];
    let undo_apply = ["--reverse", "--manifest", m.as_str(), "--apply"];
    bench
        .verb(&undo)
        .expect(0, &["DRY RUN: reown-oauth-clients --reverse: 2 of 2"]);
    assert_eq!(owner_of(&pool, a.id).await, Some(new), "reverse dry run");
    bench.verb(&undo_apply).expect(
        0,
        &[
            "APPLIED: reown-oauth-clients --reverse: 2 of 2 client(s) restored, 1 not active now",
            &format!("RESTORED\t{b}\tstatus=revoked"),
            &format!("RESTORED\t{}\tstatus=active", a.id),
        ],
    );
    for c in [a.id, b] {
        assert_eq!(owner_of(&pool, c).await, Some(old), "restored");
    }
    assert_eq!(
        owner_of(&pool, mine.id).await,
        Some(new),
        "a client the run did not change is not in its manifest"
    );
    bench.verb(&undo_apply).expect(
        0,
        &[
            "NOTHING WRITTEN: reown-oauth-clients --reverse: 0 of 2",
            &format!("ALREADY\t{}", a.id),
        ],
    );
    let (rows, live) = trail(&pool).await;
    assert_eq!((rows.len(), live), (2, 4), "a repeat writes no audit row");
    assert_eq!(rows[1].0, "oauth.client_owners_restored");
    let first: Uuid = sqlx::query_scalar(
        "SELECT id FROM security_events WHERE event_type = 'oauth.client_owners_changed'",
    )
    .fetch_one(&pool)
    .await
    .expect("the reversed run's audit row");
    assert_eq!(
        rows[1].1["reverses"],
        json!(first),
        "names what it reverses"
    );
    bench.done(&pool).await;
}

/// One bad line stops the run, whatever the good ones say.
#[sqlx::test(migrations = "../../migrations")]
async fn a_listed_id_that_breaks_a_rule_stops_the_whole_run(pool: PgPool) {
    let old = owner_client(&pool, "human", "active").await;
    let new = owner_client(&pool, "human", "active").await;
    let good = agent_client(&pool, old, "active").await;
    let pending = agent_client(&pool, old, "pending").await;
    let service = owner_client(&pool, "service", "active").await;
    let new_agent = agent_client(&pool, old, "active").await;
    let bench = Bench::new(&pool, true).await;
    for (bad, owner, why) in [
        (Uuid::new_v4(), new, "no OAuth client has this id"),
        (pending.id, new, "pending, not active"),
        (service, new, "a service client"),
        (new_agent.id, new_agent.id, "a client cannot own itself"),
    ] {
        for count in ["1", "2"] {
            let (r, m) = bench.apply(&[good.id, bad], owner, count, "any");
            r.expect(
                3,
                &[
                    "NOTHING WRITTEN: reown-oauth-clients",
                    &format!("REFUSED\t{bad}\t{why}"),
                    "nothing was written",
                ],
            );
            assert!(!Path::new(&m).exists(), "{why}");
        }
    }
    assert_eq!(owner_of(&pool, good.id).await, Some(old));
    assert_eq!(trail(&pool).await.0, vec![]);
    bench.done(&pool).await;
}

/// The owner rules of `epigraph_oauth_client_approve`, and the login.
#[sqlx::test(migrations = "../../migrations")]
async fn the_owner_must_be_active_and_the_login_a_maintenance_one(pool: PgPool) {
    let old = owner_client(&pool, "human", "active").await;
    let new = owner_client(&pool, "human", "active").await;
    let suspended = owner_client(&pool, "human", "suspended").await;
    let a = agent_client(&pool, old, "active").await;
    let bench = Bench::new(&pool, true).await;
    bench
        .reown(&[a.id], suspended, &[])
        .expect(1, &["suspended, not active"]);
    bench
        .reown(&[a.id], Uuid::new_v4(), &[])
        .expect(1, &["is not an OAuth client"]);

    let outsider = Bench::new(&pool, false).await;
    let (r, _) = outsider.apply(&[a.id], new, "1", "any");
    r.expect(1, &["epigraph_maintenance"]);
    assert_eq!(owner_of(&pool, a.id).await, Some(old));

    // CONTROL: the same act by the maintenance login goes through.
    bench.applied(&[a.id], new);
    assert_eq!(owner_of(&pool, a.id).await, Some(new));
    outsider.done(&pool).await;
    bench.done(&pool).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_reversal_holds_what_changed_since(pool: PgPool) {
    let old = owner_client(&pool, "human", "active").await;
    let gone = owner_client(&pool, "human", "active").await;
    let new = owner_client(&pool, "human", "active").await;
    let third = owner_client(&pool, "human", "active").await;
    let kept = agent_client(&pool, old, "active").await;
    let moved = agent_client(&pool, old, "active").await;
    let orphan = agent_client(&pool, gone, "active").await;
    let bench = Bench::new(&pool, true).await;
    let m = bench.applied(&[kept.id, moved.id, orphan.id], new);
    bench.applied(&[moved.id], third);
    set_status(&pool, gone, "revoked").await;

    bench
        .verb(&["--reverse", "--manifest", &m, "--apply"])
        .expect(
            3,
            &[
                "1 of 3",
                &format!("RESTORED\t{}", kept.id),
                &format!(
                    "HELD\t{}\tstatus=active\tits owner changed since the run",
                    moved.id
                ),
                &format!(
                    "HELD\t{}\tstatus=active\tits recorded owner {gone} is revoked",
                    orphan.id
                ),
            ],
        );
    assert_eq!(owner_of(&pool, kept.id).await, Some(old));
    assert_eq!(owner_of(&pool, moved.id).await, Some(third));
    assert_eq!(owner_of(&pool, orphan.id).await, Some(new));

    // A manifest that lost a line is refused.
    let text = std::fs::read_to_string(&m).expect("manifest");
    let cut: Vec<&str> = text.lines().take(2).collect();
    let short = bench.manifest();
    std::fs::write(&short, cut.join("\n")).expect("short manifest");
    bench
        .verb(&["--reverse", "--manifest", &short])
        .expect(1, &["refusing a damaged manifest"]);
    // So is another verb's, whatever its lines hold.
    std::fs::write(
        &short,
        text.replacen("reown-oauth-clients", "backfill-snapshot-groups", 1),
    )
    .expect("another verb's manifest");
    bench
        .verb(&["--reverse", "--manifest", &short])
        .expect(1, &["is not a reown-oauth-clients manifest"]);
    bench.done(&pool).await;
}

/// The count alone does not see it: the same clients, another old owner.
#[sqlx::test(migrations = "../../migrations")]
async fn an_owner_changed_since_the_dry_run_stops_the_apply(pool: PgPool) {
    let old = owner_client(&pool, "human", "active").await;
    let new = owner_client(&pool, "human", "active").await;
    let third = owner_client(&pool, "human", "active").await;
    let a = agent_client(&pool, old, "active").await;
    let bench = Bench::new(&pool, true).await;
    let plan = bench.plan(&[a.id], new);
    bench.applied(&[a.id], third);
    let (r, m) = bench.apply(&[a.id], new, "1", &plan);
    r.expect(1, &["--confirm-plan is not the digest"]);
    assert_eq!(owner_of(&pool, a.id).await, Some(third));
    assert!(!Path::new(&m).exists());
    // CONTROL: with the new dry run's digest it goes through.
    bench.applied(&[a.id], new);
    bench.done(&pool).await;
}

/// The owner is locked: one being suspended by another session is waited for,
/// not read as it was.
#[sqlx::test(migrations = "../../migrations")]
async fn an_owner_being_suspended_is_not_named(pool: PgPool) {
    let old = owner_client(&pool, "human", "active").await;
    let new = owner_client(&pool, "human", "active").await;
    let a = agent_client(&pool, old, "active").await;
    let bench = Bench::new(&pool, true).await;
    let plan = bench.plan(&[a.id], new);
    let mut other = pool.begin().await.expect("another session");
    sqlx::query("UPDATE oauth_clients SET status = 'suspended' WHERE id = $1")
        .bind(new)
        .execute(&mut *other)
        .await
        .expect("suspend, uncommitted");
    let (r, _) = bench.apply(&[a.id], new, "1", &plan);
    r.expect(1, &["locking the owner clients"]);
    other.commit().await.expect("commit the suspension");
    assert_eq!(owner_of(&pool, a.id).await, Some(old));
    bench.done(&pool).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn no_run_closes_an_ownership_cycle(pool: PgPool) {
    let person = owner_client(&pool, "human", "active").await;
    let a = agent_client(&pool, person, "active").await.id;
    let b = agent_client(&pool, person, "active").await.id;
    let c = agent_client(&pool, person, "active").await.id;
    let bench = Bench::new(&pool, true).await;
    // c answers to b, b to a, a to the person: allowed, and printed.
    let first = bench.applied(&[b], a);
    bench.reown(&[c], b, &[]).expect(
        0,
        &[
            &format!("NEW-OWNER'S-OWNER\t{a}"),
            "type=agent status=active",
        ],
    );
    bench.applied(&[c], b);
    // a may then answer to neither, directly or two steps away.
    for owner in [b, c] {
        let (r, _) = bench.apply(&[a], owner, "1", "any");
        r.expect(
            3,
            &[
                &format!("REFUSED\t{a}\tthe new owner {owner} answers to this client"),
                "ownership cycle",
            ],
        );
    }
    assert_eq!(owner_of(&pool, a).await, Some(person));

    // Nor does a reversal close one: b back to the person, a to b, and then
    // the first run's record says b answered to the person, so make the old
    // owner one that now answers to b.
    let d = agent_client(&pool, person, "active").await.id;
    let e = agent_client(&pool, d, "active").await.id;
    let undo = bench.applied(&[e], person);
    bench.applied(&[d], e);
    bench
        .verb(&["--reverse", "--manifest", &undo, "--apply"])
        .expect(
            3,
            &[&format!("HELD\t{e}"), "would leave an ownership cycle"],
        );
    assert_eq!(owner_of(&pool, e).await, Some(person));
    bench
        .verb(&["--reverse", "--manifest", &first, "--apply"])
        .expect(0, &["1 of 1"]);

    // A loop already in the data: the walk ends, and nobody outside answers
    // for the owner, so it is not named. A person can be named for its member.
    for (x, y) in [(d, e), (e, d)] {
        sqlx::query("UPDATE oauth_clients SET owner_id = $2 WHERE id = $1")
            .bind(x)
            .bind(y)
            .execute(&pool)
            .await
            .expect("a loop");
    }
    bench
        .reown(&[c], d, &[])
        .expect(1, &["is a loop or longer than 32"]);
    bench.applied(&[d], person);
    bench.done(&pool).await;
}

/// The read-only selection query of docs/deploy.md.
fn selection_query() -> String {
    let doc = include_str!("../../../docs/deploy.md");
    let (_, at) = doc
        .split_once("**Changing the owner of an active agent client.**")
        .expect("the section");
    let (_, sql) = at.split_once("```sql\n").expect("the query");
    sql.split_once("```").expect("its end").0.to_string()
}

/// 348's test, printed per client; and the documented query runs as the
/// maintenance role, selects the active agents only and says the same.
#[sqlx::test(migrations = "../../migrations")]
async fn each_clients_origin_is_printed_and_the_documented_query_agrees(pool: PgPool) {
    let old = owner_client(&pool, "human", "active").await;
    let new = owner_client(&pool, "human", "active").await;
    let unlinked = agent_row(&pool, old, "active", "unlinked", None).await;
    let minted = agent_row(&pool, old, "active", "minted", Some("derived")).await;
    let made = agent_client(&pool, old, "active").await.id;
    agent_client(&pool, old, "pending").await;
    let bench = Bench::new(&pool, true).await;
    let r = bench.reown(&[unlinked, minted, made], new, &[]);
    r.expect(0, &["(2 self-registered, 1 created with an owner)"]);
    for (id, origin) in [
        (unlinked, "self-registered"),
        (minted, "self-registered"),
        (made, "created with an owner"),
    ] {
        let line = r
            .stdout
            .lines()
            .find(|l| l.starts_with(&format!("CLIENT\t{id}")))
            .expect("its line");
        assert!(
            line.contains(&format!("\t{origin}\tcreated=2")),
            "{origin}: {line}"
        );
    }

    // Named by an operator, and guessed again once that is reversed.
    let m = bench.applied(&[minted], new);
    for named in [true, false] {
        let mut want = vec![
            (unlinked, "self-registered".to_string(), false),
            (minted, "self-registered".to_string(), named),
            (made, "created with an owner".to_string(), false),
        ];
        want.sort();
        assert_eq!(documented_rows(&pool).await, want);
        if named {
            bench
                .verb(&["--reverse", "--manifest", &m, "--apply"])
                .expect(0, &["1 of 1"]);
        }
    }
    bench.done(&pool).await;
}

/// What the documented query says, as the maintenance role, by id.
async fn documented_rows(pool: &PgPool) -> Vec<(Uuid, String, bool)> {
    let mut rows: Vec<(Uuid, String, bool)> =
        fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
            let sql = format!(
                "SELECT id, origin, owner_named FROM ({}) q",
                selection_query().trim().trim_end_matches(';')
            );
            let r = sqlx::query_as(&sql).fetch_all(&mut *conn).await;
            (conn, r)
        })
        .await
        .expect("the documented query runs");
    rows.sort();
    rows
}

/// `/oauth/register` takes an agent's `client_id` from the caller.
#[sqlx::test(migrations = "../../migrations")]
async fn a_client_id_cannot_forge_a_report_line(pool: PgPool) {
    let old = owner_client(&pool, "human", "active").await;
    let new = owner_client(&pool, "human", "active").await;
    let id = agent_row(&pool, old, "active", "x\nREFUSED\tforged", None).await;
    let bench = Bench::new(&pool, true).await;
    let r = bench.reown(&[id], new, &[]);
    r.expect(0, &["\"x\\nREFUSED\\tforged\""]);
    assert!(
        !r.stdout.lines().any(|l| l.starts_with("REFUSED")),
        "{}",
        r.show()
    );
    bench.done(&pool).await;
}
