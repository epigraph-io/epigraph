//! `epigraph-privatize` against the API's own seal routes.
//!
//! The binary is spawned as an operator runs it and talks HTTP to the four real
//! handlers over a real database. The bin's unit tests drive it against a server
//! written to agree with it; what the client and the server must agree on about
//! epochs, keys and ciphertexts is tested here.

#[path = "../../epigraph-api/tests/privatization_fixture.rs"]
mod fx;

use std::sync::{Arc, Mutex};

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use epigraph_api::routes::privatization as routes;
use epigraph_crypto::base_key_fingerprint;
use fx::viewer_fixture;
use sqlx::PgPool;
use uuid::Uuid;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-privatize");

/// The base key of each epoch.
const KEYS: [[u8; 32]; 3] = [[0x10; 32], [0x21; 32], [0x32; 32]];
/// A key nobody's group has.
const MISTYPED: [u8; 32] = [0xee; 32];

/// What happens on the way between the client and the handlers.
#[derive(Default)]
struct Way {
    /// Make this the active epoch right after the next unseal-commit succeeds.
    rotate_after_unseal: Option<i32>,
    /// Serve the seal manifest a claim at a time, and refuse every seal-commit
    /// after the first.
    seal_only_one: bool,
    seal_commits: usize,
}

struct Rig {
    pool: PgPool,
    world: fx::World,
    group: Uuid,
    plan: Uuid,
    claims: Vec<Uuid>,
    api: String,
    way: Arc<Mutex<Way>>,
}

struct Run {
    ok: bool,
    text: String,
}

/// `EPOCH=HEX`.
fn at(epoch: usize, key: &[u8; 32]) -> String {
    format!("{epoch}={}", hex::encode(key))
}

/// The key of `epoch`, as an argument.
fn key(epoch: usize) -> String {
    at(epoch, &KEYS[epoch])
}

fn name(epoch: usize) -> String {
    base_key_fingerprint(&KEYS[epoch], u32::try_from(epoch).unwrap())
}

async fn rotate(pool: &PgPool, group: Uuid, next: i32) {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query(
        "UPDATE group_key_epochs SET status = 'retired', retired_at = now() \
          WHERE group_id = $1 AND status = 'active'",
    )
    .bind(group)
    .execute(&mut *tx)
    .await
    .expect("retire the active epoch");
    sqlx::query("INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, $2, 'active')")
        .bind(group)
        .bind(next)
        .execute(&mut *tx)
        .await
        .expect("open the next epoch");
    tx.commit().await.expect("commit");
}

/// An applied seal plan over `claims`.
async fn applied_plan(pool: &PgPool, world: &fx::World, claims: &[Uuid]) -> Uuid {
    let (plan, _) = fx::create_plan_with_mode(pool, world, claims, "seal").await;
    let correlation = fx::dispatch(pool, world, plan, "applying").await;
    let scoped = fx::scoped(pool).await;
    fx::run_apply(&scoped, &fx::apply_job(plan, world.actor, &correlation), 50)
        .await
        .expect("apply the restrict pass");
    assert_eq!(fx::plan_state(pool, plan).await, "applied", "PREMISE");
    plan
}

impl Rig {
    /// An applied seal plan over `count` claims, none sealed yet, and its server.
    async fn new(pool: &PgPool, count: usize) -> Self {
        Self::reading_at_most(pool, count, 10 * 1024 * 1024).await
    }

    /// [`Rig::new`], with a server that reads request bodies up to `max` bytes and
    /// says so.
    async fn reading_at_most(pool: &PgPool, count: usize, max: usize) -> Self {
        let world = fx::World::seed(pool).await;
        let group = world.target_group;
        sqlx::query(
            "UPDATE groups SET kind = 'team', public_key = decode(repeat('ab', 32), 'hex') \
              WHERE id = $1",
        )
        .bind(group)
        .execute(pool)
        .await
        .expect("a keyed team");
        sqlx::query(
            "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
             ON CONFLICT DO NOTHING",
        )
        .bind(group)
        .execute(pool)
        .await
        .expect("epoch 0");
        let mut claims = Vec::new();
        for n in 0..count {
            let claim =
                viewer_fixture::seed_public_claim(pool, world.actor, &format!("text {n}")).await;
            let evidence = viewer_fixture::seed_evidence(pool, claim, "document").await;
            sqlx::query("UPDATE evidence SET raw_content = $2 WHERE id = $1")
                .bind(evidence)
                .bind(format!("body {n}"))
                .execute(pool)
                .await
                .expect("the evidence body");
            claims.push(claim);
        }
        let plan = applied_plan(pool, &world, &claims).await;
        fx::register_server_key(pool).await;

        let way = Arc::new(Mutex::new(Way::default()));
        let on_the_way = {
            let (way, pool) = (way.clone(), pool.clone());
            move |request: Request, next: Next| {
                let (way, pool) = (way.clone(), pool.clone());
                async move { pass(&way, &pool, group, request, next).await }
            }
        };
        let mut state = fx::signing_state(pool).await;
        state.config.max_request_size = max;
        let base = "/api/v1/admin/privatization/plans/:id";
        let app = axum::Router::new()
            .route(
                &format!("{base}/seal-manifest"),
                axum::routing::get(routes::seal_manifest),
            )
            .route(
                &format!("{base}/seal-commit"),
                axum::routing::post(routes::seal_commit),
            )
            .route(
                &format!("{base}/unseal-manifest"),
                axum::routing::get(routes::unseal_manifest),
            )
            .route(
                &format!("{base}/unseal-commit"),
                axum::routing::post(routes::unseal_commit),
            )
            .layer(axum::Extension(fx::auth_for(world.actor)))
            .layer(axum::middleware::from_fn(on_the_way))
            .layer(axum::extract::DefaultBodyLimit::max(max))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let api = format!("http://{}", listener.local_addr().expect("the address"));
        tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
        Self {
            pool: pool.clone(),
            world,
            group,
            plan,
            claims,
            api,
            way,
        }
    }

    /// Run the binary: a subcommand, then its flags.
    async fn run(&self, command: &str, flags: &[(&str, String)]) -> Run {
        let mut cmd = std::process::Command::new(BIN);
        cmd.args(["--api", &self.api, "--token", "t", command, "--plan"])
            .arg(self.plan.to_string());
        for (flag, value) in flags {
            cmd.arg(flag).arg(value);
        }
        cmd.env_remove("EPIGRAPH_GROUP_BASE_KEY")
            .env_remove("EPIGRAPH_GROUP_OLD_BASE_KEY");
        let out = tokio::task::spawn_blocking(move || cmd.output())
            .await
            .expect("join")
            .expect("spawn epigraph-privatize");
        Run {
            ok: out.status.success(),
            text: format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        }
    }

    async fn run_ok(&self, command: &str, flags: &[(&str, String)]) {
        let run = self.run(command, flags).await;
        assert!(run.ok, "{command}: {}", run.text);
    }

    /// The run fails, and says `why`.
    async fn run_err(&self, command: &str, flags: &[(&str, String)], why: &str) {
        let run = self.run(command, flags).await;
        assert!(!run.ok, "{command} succeeded: {}", run.text);
        assert!(run.text.contains(why), "{command}: {}", run.text);
    }

    /// The epoch each claim is sealed at, `None` for an open one.
    async fn epochs(&self) -> Vec<Option<i32>> {
        let mut epochs = Vec::new();
        for claim in &self.claims {
            epochs.push(
                sqlx::query_scalar("SELECT epoch FROM claim_encryption WHERE claim_id = $1")
                    .bind(claim)
                    .fetch_optional(&self.pool)
                    .await
                    .expect("read the epoch"),
            );
        }
        epochs
    }

    /// Every claim opens under the key of `epoch` alone, to its own text.
    async fn assert_opens_with(&self, epoch: usize) {
        self.run_ok("unseal", &[("--base-key-hex", key(epoch))])
            .await;
        for (n, claim) in self.claims.iter().enumerate() {
            let row: (String, String) = sqlx::query_as(
                "SELECT c.content, e.raw_content FROM claims c JOIN evidence e \
                     ON e.claim_id = c.id WHERE c.id = $1",
            )
            .bind(claim)
            .fetch_one(&self.pool)
            .await
            .expect("read the text");
            assert_eq!(row, (format!("text {n}"), format!("body {n}")));
        }
    }
}

async fn pass(
    way: &Mutex<Way>,
    pool: &PgPool,
    group: Uuid,
    mut request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path().to_string();
    if way.lock().unwrap().seal_only_one {
        if path.ends_with("/seal-manifest") {
            let query = request.uri().query().unwrap_or_default();
            *request.uri_mut() = format!("{path}?limit=1&{query}").parse().expect("a uri");
        } else if path.ends_with("/seal-commit") {
            let mut way = way.lock().unwrap();
            way.seal_commits += 1;
            if way.seal_commits > 1 {
                return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
        }
    }
    let response = next.run(request).await;
    if path.ends_with("/unseal-commit") && response.status().is_success() {
        let rotate_to = way.lock().unwrap().rotate_after_unseal.take();
        if let Some(epoch) = rotate_to {
            rotate(pool, group, epoch).await;
        }
    }
    response
}

/// A rotation between a page's unseal and its seal: the run stops, no claim is
/// labelled with an epoch its ciphertext was not made at, and the next run, given
/// the newest key, seals what was left open.
#[sqlx::test(migrations = "../../migrations")]
async fn a_rotation_in_the_middle_of_a_reseal_seals_nothing_under_the_wrong_epoch(pool: PgPool) {
    let rig = Rig::new(&pool, 2).await;
    rig.run_ok(
        "seal",
        &[("--base-key-hex", key(0)), ("--first-use", name(0))],
    )
    .await;
    rotate(&pool, rig.group, 1).await;
    rig.way.lock().unwrap().rotate_after_unseal = Some(2);
    rig.run_err(
        "reseal",
        &[
            ("--old-base-key-hex", key(0)),
            ("--new-base-key-hex", key(1)),
            ("--first-use", name(1)),
        ],
        "active epoch is 2",
    )
    .await;
    assert_eq!(
        rig.epochs().await,
        [None, None],
        "open, and not mislabelled"
    );

    rig.run_ok(
        "reseal",
        &[
            ("--old-base-key-hex", key(0)),
            ("--old-base-key-hex", key(1)),
            ("--new-base-key-hex", key(2)),
            ("--first-use", name(2)),
        ],
    )
    .await;
    assert_eq!(rig.epochs().await, [Some(2), Some(2)]);
    rig.assert_opens_with(2).await;
}

/// One re-seal moves claims sealed under two retired epochs, given both keys. With
/// one of them missing it names the epoch and opens nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reseal_takes_the_keys_of_several_retired_epochs(pool: PgPool) {
    let rig = Rig::new(&pool, 2).await;
    rig.way.lock().unwrap().seal_only_one = true;
    rig.run_err(
        "seal",
        &[("--base-key-hex", key(0)), ("--first-use", name(0))],
        "503",
    )
    .await;
    rig.way.lock().unwrap().seal_only_one = false;
    rotate(&pool, rig.group, 1).await;
    rig.run_ok(
        "seal",
        &[("--base-key-hex", key(1)), ("--first-use", name(1))],
    )
    .await;
    let mut epochs = rig.epochs().await;
    epochs.sort_unstable();
    assert_eq!(epochs, [Some(0), Some(1)], "PREMISE: two epochs, one plan");
    rotate(&pool, rig.group, 2).await;

    let new = [("--new-base-key-hex", key(2)), ("--first-use", name(2))];
    for (given, missing) in [(0, 1), (1, 0)] {
        let mut flags = vec![("--old-base-key-hex", key(given))];
        flags.extend(new.clone());
        rig.run_err("reseal", &flags, &format!("epoch(s) {missing}"))
            .await;
        let mut now = rig.epochs().await;
        now.sort_unstable();
        assert_eq!(now, [Some(0), Some(1)], "nothing was opened");
    }
    let mut flags = vec![("--old-base-key-hex", format!("{},{}", key(0), key(1)))];
    flags.extend(new);
    rig.run_ok("reseal", &flags).await;
    assert_eq!(rig.epochs().await, [Some(2), Some(2)]);
    rig.assert_opens_with(2).await;
}

/// A claim of the plan sealed under another group's key stops the plan's `seal` and
/// `unseal`, which act on whole pages. The way out the refusal names works with this
/// client: a new plan without that claim seals and opens the others.
#[sqlx::test(migrations = "../../migrations")]
async fn a_new_plan_leaves_out_a_claim_sealed_under_another_groups_key(pool: PgPool) {
    let mut rig = Rig::new(&pool, 3).await;
    let first_seal = [("--base-key-hex", key(0)), ("--first-use", name(0))];
    rig.way.lock().unwrap().seal_only_one = true;
    rig.run_err("seal", &first_seal, "503").await;
    rig.way.lock().unwrap().seal_only_one = false;
    let (_, other_group) = viewer_fixture::seed_agent_with_group(&pool, "other-holder").await;
    sqlx::query("INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active')")
        .bind(other_group)
        .execute(&pool)
        .await
        .expect("the other group's epoch");
    let foreign: Vec<Uuid> =
        sqlx::query_scalar("UPDATE claim_encryption SET group_id = $1 RETURNING claim_id")
            .bind(other_group)
            .fetch_all(&pool)
            .await
            .expect("bind the one sealed claim to the other group");
    assert_eq!(foreign.len(), 1, "PREMISE");

    rig.run_err("seal", &first_seal, "new seal plan").await;
    assert_eq!(rig.epochs().await.iter().flatten().count(), 1);

    let rest: Vec<Uuid> = rig
        .claims
        .iter()
        .copied()
        .filter(|c| !foreign.contains(c))
        .collect();
    let old_plan = std::mem::replace(&mut rig.plan, applied_plan(&pool, &rig.world, &rest).await);
    rig.run_ok("seal", &first_seal).await;
    assert_eq!(rig.epochs().await, [Some(0); 3], "the other two are sealed");

    let new_plan = std::mem::replace(&mut rig.plan, old_plan);
    let stopped = rig.run("unseal", &[("--base-key-hex", key(0))]).await;
    assert!(!stopped.ok, "{}", stopped.text);
    assert_eq!(rig.epochs().await, [Some(0); 3], "and nothing is opened");
    rig.plan = new_plan;
    rig.run_ok("unseal", &[("--base-key-hex", key(0))]).await;
    for (n, claim) in rig.claims.iter().enumerate() {
        let text: String = sqlx::query_scalar("SELECT content FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("read the text");
        assert_eq!(text == format!("text {n}"), rest.contains(claim), "{text}");
    }
}

/// A mistyped sealing key seals nothing: at the first seal of an epoch its
/// fingerprint differs, and after that it does not open what the group sealed.
#[sqlx::test(migrations = "../../migrations")]
async fn a_mistyped_key_seals_nothing(pool: PgPool) {
    let rig = Rig::new(&pool, 2).await;
    let typo = |epoch: usize| at(epoch, &MISTYPED);

    // The first seal of the group: no ciphertext to try a key on.
    rig.run_err("seal", &[("--base-key-hex", key(0))], "--first-use")
        .await;
    rig.run_err(
        "seal",
        &[("--base-key-hex", typo(0)), ("--first-use", name(0))],
        "fingerprint",
    )
    .await;
    assert_eq!(rig.epochs().await, [None, None]);

    // One claim sealed with the right key; the mistyped one is tried on it.
    rig.way.lock().unwrap().seal_only_one = true;
    rig.run_err(
        "seal",
        &[("--base-key-hex", key(0)), ("--first-use", name(0))],
        "503",
    )
    .await;
    rig.way.lock().unwrap().seal_only_one = false;
    let half = rig.epochs().await;
    assert_eq!(half.iter().flatten().count(), 1, "PREMISE");
    let own_name = base_key_fingerprint(&MISTYPED, 0);
    for flags in [
        vec![("--base-key-hex", typo(0))],
        vec![("--base-key-hex", typo(0)), ("--first-use", own_name)],
    ] {
        rig.run_err("seal", &flags, "does not open").await;
        assert_eq!(rig.epochs().await, half);
    }
    // The right key needs no fingerprint any more.
    rig.run_ok("seal", &[("--base-key-hex", key(0))]).await;
    assert_eq!(rig.epochs().await, [Some(0), Some(0)]);

    // A re-seal opens nothing for a mistyped new key.
    rotate(&pool, rig.group, 1).await;
    rig.run_err(
        "reseal",
        &[
            ("--old-base-key-hex", key(0)),
            ("--new-base-key-hex", typo(1)),
            ("--first-use", name(1)),
        ],
        "fingerprint",
    )
    .await;
    // Nor for a key given with an epoch that is not the active one.
    rig.run_err(
        "reseal",
        &[
            ("--old-base-key-hex", key(0)),
            ("--new-base-key-hex", at(2, &KEYS[1])),
        ],
        "active epoch is 1",
    )
    .await;
    assert_eq!(rig.epochs().await, [Some(0), Some(0)]);
    rig.assert_opens_with(0).await;
}

/// The ledger, every column, as JSON text by row id.
async fn ledger(pool: &PgPool) -> Vec<(Uuid, String)> {
    sqlx::query_as("SELECT id, to_jsonb(p)::text FROM provenance_log p ORDER BY id")
        .fetch_all(pool)
        .await
        .expect("read the ledger")
}

/// An `oauth_clients` row for the ledger to name.
async fn ledger_client(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, created_at, updated_at) \
         VALUES (gen_random_uuid(), gen_random_uuid()::text, 'seal-ledger-client', 'human', \
                 ARRAY['claims:write'], ARRAY['claims:write'], 'active', now(), now()) \
         RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("an oauth client")
}

/// Record a change of `claim` whose ledger payload is about `bytes` long.
async fn record_a_long_change(pool: &PgPool, claim: Uuid, bytes: usize) {
    let client = ledger_client(pool).await;
    let payload = serde_json::json!([
        {"field": "properties", "before": "x".repeat(bytes), "after": null}
    ]);
    epigraph_db::ProvenanceRepository::append(
        pool,
        "claim",
        claim,
        "patch",
        client,
        client,
        &[client],
        "auto_policy",
        &[7; 32],
        &[],
        Uuid::new_v4(),
        &["claims:write".to_string()],
        Some(&payload),
    )
    .await
    .expect("a ledger row");
}

/// The flags of a re-seal from epoch 0 to epoch 1.
fn reseal_flags() -> [(&'static str, String); 3] {
    [
        ("--old-base-key-hex", key(0)),
        ("--new-base-key-hex", key(1)),
        ("--first-use", name(1)),
    ]
}

/// A page whose claims do not fit in one request together is sealed, re-sealed and
/// opened in several, and every ledger row comes back as it was.
#[sqlx::test(migrations = "../../migrations")]
async fn a_page_larger_than_one_request_is_sealed_in_several(pool: PgPool) {
    let rig = Rig::reading_at_most(&pool, 5, 64 * 1024).await;
    for claim in &rig.claims {
        record_a_long_change(&pool, *claim, 16 * 1024).await;
    }
    let before = ledger(&pool).await;
    rig.run_ok(
        "seal",
        &[("--base-key-hex", key(0)), ("--first-use", name(0))],
    )
    .await;
    assert_eq!(rig.epochs().await, [Some(0); 5]);
    rotate(&pool, rig.group, 1).await;
    rig.run_ok("reseal", &reseal_flags()).await;
    assert_eq!(rig.epochs().await, [Some(1); 5]);
    rig.assert_opens_with(1).await;
    assert_eq!(ledger(&pool).await, before);
}

/// A claim whose own seal no request holds is named and left as it was, and the
/// claims beside it are sealed.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_too_large_to_seal_is_named_and_the_others_are_sealed(pool: PgPool) {
    let rig = Rig::reading_at_most(&pool, 3, 64 * 1024).await;
    let large = rig.claims[1];
    record_a_long_change(&pool, large, 60 * 1024).await;
    let before = ledger(&pool).await;
    let run = rig
        .run(
            "seal",
            &[("--base-key-hex", key(0)), ("--first-use", name(0))],
        )
        .await;
    assert!(!run.ok, "{}", run.text);
    assert!(run.text.contains(&large.to_string()), "{}", run.text);
    assert!(run.text.contains("65536 bytes"), "{}", run.text);
    for other in [rig.claims[0], rig.claims[2]] {
        assert!(!run.text.contains(&other.to_string()), "{}", run.text);
    }
    assert_eq!(rig.epochs().await, [Some(0), None, Some(0)]);
    assert_eq!(ledger(&pool).await, before);
}

/// A claim that fitted when it was sealed, and about which rows were recorded
/// since, is not opened by a re-seal it would not fit in again. The others are
/// re-sealed, a second run finds the same, and the claim still opens.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_too_large_to_seal_again_stays_sealed(pool: PgPool) {
    let rig = Rig::reading_at_most(&pool, 3, 64 * 1024).await;
    let large = rig.claims[1];
    record_a_long_change(&pool, large, 26 * 1024).await;
    rig.run_ok(
        "seal",
        &[("--base-key-hex", key(0)), ("--first-use", name(0))],
    )
    .await;
    record_a_long_change(&pool, large, 26 * 1024).await;
    let sealed: String = sqlx::query_scalar(
        "SELECT to_jsonb(ce)::text FROM claim_encryption ce WHERE claim_id = $1",
    )
    .bind(large)
    .fetch_one(&pool)
    .await
    .expect("the ciphertext");
    rotate(&pool, rig.group, 1).await;
    for _ in 0..2 {
        let run = rig.run("reseal", &reseal_flags()).await;
        assert!(!run.ok, "{}", run.text);
        assert!(run.text.contains(&large.to_string()), "{}", run.text);
        assert!(run.text.contains("were not opened"), "{}", run.text);
        assert_eq!(rig.epochs().await, [Some(1), Some(0), Some(1)]);
        let now: String = sqlx::query_scalar(
            "SELECT to_jsonb(ce)::text FROM claim_encryption ce WHERE claim_id = $1",
        )
        .bind(large)
        .fetch_one(&pool)
        .await
        .expect("the ciphertext");
        assert_eq!(now, sealed, "its ciphertext was not touched");
    }
    rig.run_ok(
        "unseal",
        &[("--base-key-hex", key(0)), ("--base-key-hex", key(1))],
    )
    .await;
    assert_eq!(rig.epochs().await, [None, None, None]);
}

/// A claim's labels and properties change through the patch write, are sealed,
/// re-sealed under a new epoch and unsealed by the real client: while sealed no
/// earlier value is in the ledger, and afterwards every ledger row, and the
/// claim's properties, are as they were.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_a_reseal_and_an_unseal_keep_the_ledger_rows(pool: PgPool) {
    let rig = Rig::new(&pool, 2).await;
    let client = ledger_client(&pool).await;
    let claim = rig.claims[0];
    let own = serde_json::json!({"now": true});
    sqlx::query("UPDATE claims SET properties = $2 WHERE id = $1")
        .bind(claim)
        .bind(&own)
        .execute(&pool)
        .await
        .expect("properties");
    let evidence: Uuid = sqlx::query_scalar("SELECT id FROM evidence WHERE claim_id = $1")
        .bind(claim)
        .fetch_one(&pool)
        .await
        .expect("the evidence");
    let patch = serde_json::json!([
        {"field": "properties", "before": {"was": "an earlier value"}, "after": own},
        {"field": "labels", "before": ["an earlier value"], "after": []},
    ]);
    for (kind, record, action, payload) in [
        ("claim", claim, "create", None),
        ("claim", claim, "patch", Some(&patch)),
        ("evidence", evidence, "create", None),
    ] {
        epigraph_db::ProvenanceRepository::append(
            &pool,
            kind,
            record,
            action,
            client,
            client,
            &[client],
            "auto_policy",
            &[7; 32],
            &[],
            Uuid::new_v4(),
            &["claims:write".to_string()],
            payload,
        )
        .await
        .expect("a ledger row");
    }
    let before = ledger(&pool).await;
    assert_eq!(before.len(), 3, "PREMISE");

    let assert_sealed = |rows: &[(Uuid, String)]| {
        for (id, row) in rows {
            assert!(!row.contains("an earlier value"), "{row}");
            assert!(!row.contains(&"07".repeat(32)), "{row}");
            assert!(before.iter().any(|(b, _)| b == id));
        }
    };
    rig.run_ok(
        "seal",
        &[("--base-key-hex", key(0)), ("--first-use", name(0))],
    )
    .await;
    assert_sealed(&ledger(&pool).await);

    rotate(&pool, rig.group, 1).await;
    rig.run_ok(
        "reseal",
        &[
            ("--old-base-key-hex", key(0)),
            ("--new-base-key-hex", key(1)),
            ("--first-use", name(1)),
        ],
    )
    .await;
    assert_eq!(rig.epochs().await, [Some(1), Some(1)]);
    assert_sealed(&ledger(&pool).await);

    rig.assert_opens_with(1).await;
    assert_eq!(ledger(&pool).await, before);
    let after: serde_json::Value =
        sqlx::query_scalar("SELECT properties FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("properties");
    assert_eq!(after, own);
}
