//! `epigraph-operator hallucination-screen orphans`, `snowballs` and
//! `contradictions` (backlog a784836c, checks 5, 4 and 2), driven through the real binary against a `#[sqlx::test]` database
//! migrated 001 -> head, on a REAL `NOSUPERUSER` maintenance login.
//!
//! Pinned for `orphans`: exactly the current claims with BetP above 0.8 and no in-force
//! `corroborates` edge (either spelling, either direction) the VIEWER may
//! read are listed, in BetP-then-id order; a claim the viewer cannot read is
//! never listed, and an edge it cannot read does not corroborate for it; two
//! runs on an unchanged corpus on one run date are byte-identical, even after
//! a qualifying row's tuple moved; the run writes nothing.
//!
//! Pinned for `snowballs`: a chain is listed only when ignorance rises at
//! every step over three or more current, assessed, non-compound claims joined
//! by in-force `supports` edges (no other relationship) the VIEWER may read; the same determinism and
//! no-write rules.
//!
//! Pinned for `contradictions`: a pair is listed only when both claims are
//! current, non-compound, asserted by one document, each at a BetP of at least
//! 0.5 and together above 1, and an in-force, committed `contradicts` or
//! `refutes` edge joins them, all as the VIEWER may read it; the same
//! determinism and no-write rules, and the transaction is READ ONLY.

mod viewer_fixture;

use sqlx::PgPool;
use std::process::Command;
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
}

fn run_with(args: &[&str], dsn: &str) -> Run {
    let out = Command::new(BIN)
        .args(args)
        .env("RUST_LOG", "warn")
        .env_remove("DATABASE_URL")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .env(DSN_ENV, dsn)
        .output()
        .expect("spawn epigraph-operator");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

async fn maintenance_login(pool: &PgPool) -> (String, String) {
    let url = fixture::database_url_for(pool).await;
    let role = format!("screen_maint_{}", Uuid::new_v4().simple());
    sqlx::query(&format!(
        "CREATE ROLE {role} LOGIN PASSWORD 'probe-only' NOSUPERUSER IN ROLE epigraph_maintenance"
    ))
    .execute(pool)
    .await
    .expect("create role");
    let (scheme, rest) = url.split_once("://").expect("scheme");
    let (_, host) = rest.split_once('@').expect("credentials");
    (role.clone(), format!("{scheme}://{role}:probe-only@{host}"))
}

async fn drop_login(pool: &PgPool, role: &str) {
    sqlx::query(&format!("DROP ROLE {role}"))
        .execute(pool)
        .await
        .expect("drop role");
}

async fn betp(pool: &PgPool, claim: Uuid, value: f64) {
    sqlx::query("UPDATE claims SET pignistic_prob = $2 WHERE id = $1")
        .bind(claim)
        .bind(value)
        .execute(pool)
        .await
        .expect("set pignistic_prob");
}

async fn corroborates(pool: &PgPool, source: Uuid, target: Uuid, spelling: &str) -> Uuid {
    let id = fixture::seed_edge(pool, source, target).await;
    sqlx::query("UPDATE edges SET relationship = $2 WHERE id = $1")
        .bind(id)
        .bind(spelling)
        .execute(pool)
        .await
        .expect("relationship");
    id
}

/// The listed claim ids, in output order.
fn listed(stdout: &str) -> Vec<Uuid> {
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).expect("one JSON document");
    v["claims"]
        .as_array()
        .expect("claims")
        .iter()
        .map(|c| c["claim_id"].as_str().unwrap().parse().unwrap())
        .collect()
}

async fn write_counts(pool: &PgPool) -> (i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM claims), (SELECT count(*) FROM edges), \
                (SELECT count(*) FROM security_events)",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

#[sqlx::test(migrations = "../../migrations")]
async fn orphans_lists_exactly_the_uncorroborated_confident_claims_the_viewer_reads(pool: PgPool) {
    let (login, dsn) = maintenance_login(&pool).await;
    let (viewer, mine) = fixture::seed_agent_with_group(&pool, "screen-viewer").await;
    let (stranger, theirs) = fixture::seed_agent_with_group(&pool, "screen-stranger").await;
    let filler = fixture::seed_public_claim(&pool, stranger, "screen filler").await;

    // Listed: confident, uncorroborated, readable.
    let lone_a = fixture::seed_public_claim(&pool, stranger, "screen lone a").await;
    let lone_b = fixture::seed_public_claim(&pool, stranger, "screen lone b").await;
    let top = fixture::seed_public_claim(&pool, stranger, "screen top").await;
    let own_group = fixture::seed_group_claim(&pool, viewer, mine, "screen own group").await;
    let retracted = fixture::seed_public_claim(&pool, stranger, "screen retracted").await;
    let hidden_edge = fixture::seed_public_claim(&pool, stranger, "screen hidden edge").await;
    // Not listed.
    let corroborated = fixture::seed_public_claim(&pool, stranger, "screen corroborated").await;
    let upper = fixture::seed_public_claim(&pool, stranger, "screen upper").await;
    let as_target = fixture::seed_public_claim(&pool, stranger, "screen as target").await;
    let low = fixture::seed_public_claim(&pool, stranger, "screen low").await;
    let at_threshold = fixture::seed_public_claim(&pool, stranger, "screen threshold").await;
    let private = fixture::seed_group_claim(&pool, stranger, theirs, "screen private").await;
    let nan = fixture::seed_public_claim(&pool, stranger, "screen nan").await;
    let retired = fixture::seed_public_claim(&pool, stranger, "screen retired").await;

    for (c, v) in [
        (lone_a, 0.9),
        (lone_b, 0.9),
        (top, 0.99),
        (own_group, 0.85),
        (retracted, 0.95),
        (hidden_edge, 0.93),
        (corroborated, 0.97),
        (upper, 0.96),
        (as_target, 0.94),
        (low, 0.5),
        (at_threshold, 0.8),
        (private, 0.99),
        (retired, 0.99),
    ] {
        betp(&pool, c, v).await;
    }
    betp(&pool, nan, f64::NAN).await;
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(retired)
        .execute(&pool)
        .await
        .unwrap();
    corroborates(&pool, corroborated, filler, "corroborates").await;
    corroborates(&pool, upper, filler, "CORROBORATES").await;
    corroborates(&pool, filler, as_target, "corroborates").await;
    let gone = corroborates(&pool, retracted, filler, "corroborates").await;
    sqlx::query("UPDATE edges SET valid_to = now() - interval '1 day' WHERE id = $1")
        .bind(gone)
        .execute(&pool)
        .await
        .unwrap();
    // An edge private to the stranger's group: it does not corroborate for
    // the viewer.
    let private_edge = corroborates(&pool, hidden_edge, filler, "corroborates").await;
    sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $2, co_owner_group_id = NULL \
          WHERE id = $1",
    )
    .bind(private_edge)
    .bind(theirs)
    .execute(&pool)
    .await
    .unwrap();

    let v = viewer.to_string();
    let args = [
        "hallucination-screen",
        "orphans",
        "--viewer",
        v.as_str(),
        "--run-date",
        "2026-01-05",
    ];
    let before = write_counts(&pool).await;
    let first = run_with(&args, &dsn);
    assert_eq!(first.code, 0, "{}", first.show());
    let (lo, hi) = if lone_a < lone_b {
        (lone_a, lone_b)
    } else {
        (lone_b, lone_a)
    };
    assert_eq!(
        listed(&first.stdout),
        vec![top, retracted, hidden_edge, lo, hi, own_group],
        "BetP descending, then id:\n{}",
        first.show()
    );
    let doc: serde_json::Value = serde_json::from_str(first.stdout.trim()).unwrap();
    assert_eq!(doc["run_date"], "2026-01-05");
    assert_eq!(doc["check"], "orphans");
    assert_eq!(doc["count"], 6);
    assert_eq!(doc["viewer"], v.as_str());

    // Move a qualifying row's tuple (an unrelated column), then run again:
    // byte-identical output.
    sqlx::query("UPDATE claims SET updated_at = now() + interval '1 hour' WHERE id = ANY($1)")
        .bind(vec![top, lo])
        .execute(&pool)
        .await
        .unwrap();
    let second = run_with(&args, &dsn);
    assert_eq!(second.code, 0, "{}", second.show());
    assert_eq!(first.stdout, second.stdout, "two runs are byte-identical");
    assert_eq!(
        write_counts(&pool).await,
        before,
        "the screen writes nothing"
    );

    // The stranger's viewer reads its own private claim, and its private
    // edge corroborates for it.
    let s = stranger.to_string();
    let theirs_run = run_with(
        &[
            "hallucination-screen",
            "orphans",
            "--viewer",
            &s,
            "--run-date",
            "2026-01-05",
        ],
        &dsn,
    );
    assert_eq!(theirs_run.code, 0, "{}", theirs_run.show());
    let got = listed(&theirs_run.stdout);
    assert!(got.contains(&private), "{}", theirs_run.show());
    assert!(!got.contains(&hidden_edge), "{}", theirs_run.show());
    assert!(!got.contains(&own_group), "{}", theirs_run.show());

    drop_login(&pool, &login).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_unknown_viewer_is_refused(pool: PgPool) {
    let (login, dsn) = maintenance_login(&pool).await;
    let nobody = Uuid::new_v4().to_string();
    for check in ["orphans", "snowballs", "contradictions"] {
        let run = run_with(&["hallucination-screen", check, "--viewer", &nobody], &dsn);
        assert_eq!(run.code, 1, "{check}: {}", run.show());
        assert!(run.stdout.is_empty(), "{check}: {}", run.show());
    }
    drop_login(&pool, &login).await;
}

async fn interval(pool: &PgPool, claim: Uuid, bel: f64, pl: f64) {
    sqlx::query("UPDATE claims SET belief = $2, plausibility = $3 WHERE id = $1")
        .bind(claim)
        .bind(bel)
        .bind(pl)
        .execute(pool)
        .await
        .expect("set the interval");
}

/// Public claims whose ignorance is each of `widths` (belief 0.2), joined in
/// order by `rel` edges, ancestor -> descendant.
async fn chain(pool: &PgPool, author: Uuid, name: &str, widths: &[f64], rel: &str) -> Vec<Uuid> {
    let mut ids = Vec::new();
    for (i, w) in widths.iter().enumerate() {
        let c = fixture::seed_public_claim(pool, author, &format!("snowball {name} {i}")).await;
        interval(pool, c, 0.2, 0.2 + w).await;
        if let Some(prev) = ids.last() {
            corroborates(pool, *prev, c, rel).await;
        }
        ids.push(c);
    }
    ids
}

/// The listed chains as claim ids, in output order.
fn chains(stdout: &str) -> Vec<Vec<Uuid>> {
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).expect("one JSON document");
    v["chains"]
        .as_array()
        .expect("chains")
        .iter()
        .map(|c| {
            c["claims"]
                .as_array()
                .expect("claims")
                .iter()
                .map(|m| m["claim_id"].as_str().unwrap().parse().unwrap())
                .collect()
        })
        .collect()
}

#[sqlx::test(migrations = "../../migrations")]
async fn snowballs_lists_exactly_the_rising_chains_the_viewer_reads(pool: PgPool) {
    let (login, dsn) = maintenance_login(&pool).await;
    let (viewer, _mine) = fixture::seed_agent_with_group(&pool, "snow-viewer").await;
    let (stranger, theirs) = fixture::seed_agent_with_group(&pool, "snow-stranger").await;
    let rising = [0.1, 0.3, 0.5];

    // Listed, by total rise: 0.6, 0.5, then two of 0.4 (by end id).
    let long = chain(&pool, stranger, "long", &[0.1, 0.2, 0.4, 0.7], "supports").await;
    let vacuous = chain(&pool, stranger, "vacuous", &[0.5, 0.7, 0.8], "SUPPORTS").await;
    interval(&pool, vacuous[2], 0.0, 1.0).await;
    let tie_a = chain(&pool, stranger, "tie a", &rising, "supports").await;
    let tie_b = chain(&pool, stranger, "tie b", &rising, "supports").await;
    // A step back to the start of `long` closes a cycle: ignorance falls
    // along it, so it is no step.
    corroborates(&pool, long[3], long[0], "supports").await;

    // Not listed.
    chain(&pool, stranger, "two claims", &[0.1, 0.5], "supports").await;
    chain(&pool, stranger, "dips", &[0.1, 0.3, 0.2, 0.4], "supports").await;
    chain(&pool, stranger, "noise", &[0.1, 0.3, 0.305], "supports").await;
    chain(&pool, stranger, "falls", &[0.5, 0.3, 0.1], "supports").await;
    // Rising all the same, but over a relationship that is no step: another
    // meaning, or a stored direction that is not settled.
    for rel in [
        "elaborates",
        "derived_from",
        "derives_from",
        "DERIVED_FROM",
        "refutes",
        "corroborates",
        "decomposes_to",
    ] {
        chain(&pool, stranger, rel, &rising, rel).await;
    }
    let unassessed = chain(&pool, stranger, "unassessed", &rising, "supports").await;
    sqlx::query("UPDATE claims SET belief = NULL, plausibility = NULL WHERE id = $1")
        .bind(unassessed[1])
        .execute(&pool)
        .await
        .unwrap();
    let retired = chain(&pool, stranger, "retired", &rising, "supports").await;
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(retired[1])
        .execute(&pool)
        .await
        .unwrap();
    let lapsed = chain(&pool, stranger, "lapsed", &rising, "supports").await;
    sqlx::query("UPDATE edges SET valid_to = now() - interval '1 day' WHERE target_id = $1")
        .bind(lapsed[2])
        .execute(&pool)
        .await
        .unwrap();
    let compound = chain(&pool, stranger, "compound", &rising, "supports").await;
    let atom = fixture::seed_public_claim(&pool, stranger, "snowball compound atom").await;
    corroborates(&pool, compound[1], atom, "decomposes_to").await;
    // A rule is not compound even when decomposed, so only the step's own
    // relationship keeps its `decomposes_to` out of a chain.
    let rule = chain(&pool, stranger, "rule", &rising[..2], "supports").await;
    let conclusion = fixture::seed_public_claim(&pool, stranger, "snowball conclusion").await;
    sqlx::query("UPDATE claims SET labels = ARRAY['rule'] WHERE id = $1")
        .bind(rule[1])
        .execute(&pool)
        .await
        .unwrap();
    corroborates(&pool, rule[1], conclusion, "rule_conclusion").await;
    let part = fixture::seed_public_claim(&pool, stranger, "snowball rule part").await;
    interval(&pool, part, 0.2, 0.7).await;
    corroborates(&pool, rule[1], part, "decomposes_to").await;
    // Hidden from the viewer: a chain through a private claim, and one
    // through a private edge.
    let private = chain(&pool, stranger, "private claim", &rising[..1], "supports").await;
    let secret = fixture::seed_group_claim(&pool, stranger, theirs, "snowball secret").await;
    interval(&pool, secret, 0.2, 0.5).await;
    let tail = fixture::seed_public_claim(&pool, stranger, "snowball secret tail").await;
    interval(&pool, tail, 0.2, 0.7).await;
    corroborates(&pool, private[0], secret, "supports").await;
    corroborates(&pool, secret, tail, "supports").await;
    let hidden = chain(&pool, stranger, "private edge", &rising, "supports").await;
    sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $2, co_owner_group_id = NULL \
          WHERE target_id = $1",
    )
    .bind(hidden[1])
    .bind(theirs)
    .execute(&pool)
    .await
    .unwrap();
    // A private claim at either end of still-PUBLIC edges (the edge trigger
    // would have made them private): only the claim filters hide these, the
    // source's for the first and the target's for the second.
    let private_start = chain(&pool, stranger, "private start", &rising, "supports").await;
    let private_end = chain(&pool, stranger, "private end", &rising, "supports").await;
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = ANY($1::uuid[])",
    )
    .bind(vec![private_start[0], private_end[2]])
    .bind(theirs)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let public_edges: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE visibility = 'public' \
            AND (source_id = $1 OR target_id = $2)",
    )
    .bind(private_start[0])
    .bind(private_end[2])
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(public_edges, 2, "calibration: the edges stayed public");

    let v = viewer.to_string();
    let args = [
        "hallucination-screen",
        "snowballs",
        "--viewer",
        v.as_str(),
        "--run-date",
        "2026-01-05",
    ];
    let before = write_counts(&pool).await;
    let first = run_with(&args, &dsn);
    assert_eq!(first.code, 0, "{}", first.show());
    let mut tied = [tie_a.clone(), tie_b.clone()];
    tied.sort_by_key(|c| c[2]);
    let [t1, t2] = tied;
    assert_eq!(
        chains(&first.stdout),
        vec![long.clone(), vacuous.clone(), t1, t2],
        "{}",
        first.show()
    );
    let doc: serde_json::Value = serde_json::from_str(first.stdout.trim()).unwrap();
    assert_eq!(doc["check"], "snowballs");
    assert_eq!(doc["check_number"], 4);
    assert_eq!(doc["run_date"], "2026-01-05");
    assert_eq!(doc["viewer"], v.as_str());
    assert_eq!(doc["count"], 4);
    assert_eq!(doc["chains"][0]["end_is_vacuous"], false);
    assert_eq!(doc["chains"][1]["end_is_vacuous"], true);
    assert!(doc["chains"][0]["claims"][0]["via"].is_null());
    assert_eq!(doc["chains"][1]["claims"][1]["via"], "SUPPORTS");

    // Move rows' tuples (an unrelated column), then run again.
    sqlx::query("UPDATE claims SET updated_at = now() + interval '1 hour' WHERE id = ANY($1)")
        .bind(vec![long[0], tie_a[1]])
        .execute(&pool)
        .await
        .unwrap();
    let second = run_with(&args, &dsn);
    assert_eq!(first.stdout, second.stdout, "two runs are byte-identical");
    assert_eq!(
        write_counts(&pool).await,
        before,
        "the screen writes nothing"
    );

    // The stranger reads its private claims and edge, so all four chains are
    // listed for it: the viewer filters alone hid them.
    let s = stranger.to_string();
    let run = run_with(&["hallucination-screen", "snowballs", "--viewer", &s], &dsn);
    assert_eq!(run.code, 0, "{}", run.show());
    let got = chains(&run.stdout);
    assert!(
        got.contains(&vec![private[0], secret, tail]),
        "{}",
        run.show()
    );
    for c in [&hidden, &private_start, &private_end] {
        assert!(got.contains(c), "{}", run.show());
    }
    assert_eq!(got.len(), 8, "{}", run.show());

    drop_login(&pool, &login).await;
}

/// A public `papers` row, or one `group` owns, of the document `key`.
async fn paper(pool: &PgPool, key: &str, group: Option<Uuid>) -> Uuid {
    let (visibility, owner) = group.map_or(("public", Uuid::nil()), |g| ("group", g));
    sqlx::query_scalar(
        "INSERT INTO papers (doi, title, visibility, owner_group_id) \
         VALUES ($1, 'screened', $2, $3) RETURNING id",
    )
    .bind(key)
    .bind(visibility)
    .bind(owner)
    .fetch_one(pool)
    .await
    .expect("paper")
}

async fn asserts(pool: &PgPool, paper: Uuid, claim: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'paper', $2, 'claim', 'asserts') RETURNING id",
    )
    .bind(paper)
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("asserts")
}

/// Two public claims of `paper` with these BetPs, joined by a `rel` edge.
async fn opposed(
    pool: &PgPool,
    author: Uuid,
    paper: Uuid,
    betps: [f64; 2],
    rel: &str,
) -> [Uuid; 2] {
    let mut ids = [Uuid::nil(); 2];
    for (id, value) in ids.iter_mut().zip(betps) {
        *id =
            fixture::seed_public_claim(pool, author, &format!("opposed {}", Uuid::new_v4())).await;
        betp(pool, *id, value).await;
        asserts(pool, paper, *id).await;
    }
    corroborates(pool, ids[0], ids[1], rel).await;
    ids
}

fn sorted(mut ids: [Uuid; 2]) -> [Uuid; 2] {
    ids.sort();
    ids
}

/// The listed pairs as claim ids, in output order.
fn listed_pairs(stdout: &str) -> Vec<[Uuid; 2]> {
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).expect("one JSON document");
    v["pairs"]
        .as_array()
        .expect("pairs")
        .iter()
        .map(|p| {
            [0, 1].map(|i| {
                p["claims"][i]["claim_id"]
                    .as_str()
                    .unwrap()
                    .parse()
                    .unwrap()
            })
        })
        .collect()
}

async fn hide_edge(pool: &PgPool, edge: Uuid, group: Uuid) {
    sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $2, co_owner_group_id = NULL \
          WHERE id = $1",
    )
    .bind(edge)
    .bind(group)
    .execute(pool)
    .await
    .expect("hide edge");
}

/// A candidate edge into claim `target`, rejected by `decider` when `reject`.
async fn undecided(
    pool: &PgPool,
    decider: Uuid,
    (source, source_type): (Uuid, &str),
    target: Uuid,
    rel: &str,
    reject: bool,
) {
    let mut tx = pool.begin().await.expect("begin");
    let edge: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            candidate_state) \
         VALUES ($1, $2, $3, 'claim', $4, 'candidate') RETURNING id",
    )
    .bind(source)
    .bind(source_type)
    .bind(target)
    .bind(rel)
    .fetch_one(&mut *tx)
    .await
    .expect("candidate edge");
    if reject {
        sqlx::query("SELECT set_config('epigraph.principal_id', $1, true)")
            .bind(decider.to_string())
            .execute(&mut *tx)
            .await
            .expect("who decides");
        sqlx::query(
            "UPDATE edges SET candidate_state = 'rejected', candidate_reason = 'r' WHERE id = $1",
        )
        .bind(edge)
        .execute(&mut *tx)
        .await
        .expect("reject");
    }
    tx.commit().await.expect("commit");
}

async fn lapse(pool: &PgPool, source: Uuid, target: Uuid) {
    let done = sqlx::query(
        "UPDATE edges SET valid_to = now() - interval '1 day' \
          WHERE source_id = $1 AND target_id = $2",
    )
    .bind(source)
    .bind(target)
    .execute(pool)
    .await
    .expect("lapse");
    assert_eq!(done.rows_affected(), 1, "calibration: one edge lapsed");
}

#[sqlx::test(migrations = "../../migrations")]
async fn contradictions_lists_exactly_the_believed_opposed_pairs_of_one_paper(pool: PgPool) {
    let (login, dsn) = maintenance_login(&pool).await;
    let (viewer, _mine) = fixture::seed_agent_with_group(&pool, "contra-viewer").await;
    let (author, theirs) = fixture::seed_agent_with_group(&pool, "contra-author").await;
    let one = paper(&pool, "10.1/screen-one", None).await;
    let two = paper(&pool, "10.1/screen-two", None).await;

    // Listed, by excess: 0.8, 0.6, 0.5, then two of 0.25 (by id).
    let top = opposed(&pool, author, one, [0.9, 0.9], "contradicts").await;
    let refuted = opposed(&pool, author, one, [0.9, 0.7], "REFUTES").await;
    // Several edges and several shared papers are still one pair.
    let twice = opposed(&pool, author, two, [0.75, 0.75], "contradicts").await;
    corroborates(&pool, twice[1], twice[0], "refutes").await;
    asserts(&pool, one, twice[0]).await;
    asserts(&pool, one, twice[1]).await;
    let tie_a = opposed(&pool, author, one, [0.5, 0.75], "contradicts").await;
    let tie_b = opposed(&pool, author, one, [0.75, 0.5], "contradicts").await;

    // Not listed: settled (one side disbelieved, even where the two exceed 1),
    // or no more than 1 in total.
    opposed(&pool, author, one, [0.9, 0.05], "contradicts").await;
    opposed(&pool, author, one, [0.95, 0.49], "contradicts").await;
    opposed(&pool, author, one, [0.1, 0.95], "contradicts").await;
    opposed(&pool, author, one, [f64::NAN, 0.9], "contradicts").await;
    opposed(&pool, author, one, [0.5, 0.5], "contradicts").await;
    opposed(&pool, author, one, [0.5, 0.505], "contradicts").await;
    opposed(&pool, author, one, [0.9, f64::NAN], "contradicts").await;
    let unassessed = opposed(&pool, author, one, [0.9, 0.9], "contradicts").await;
    sqlx::query("UPDATE claims SET pignistic_prob = NULL WHERE id = $1")
        .bind(unassessed[0])
        .execute(&pool)
        .await
        .unwrap();
    // Another relationship, or a contradiction that is no longer in force.
    opposed(&pool, author, one, [0.9, 0.9], "supports").await;
    let lapsed = opposed(&pool, author, one, [0.9, 0.9], "contradicts").await;
    lapse(&pool, lapsed[0], lapsed[1]).await;
    // A contradiction, or a paper's assertion, that nobody has decided on or
    // that was rejected.
    for reject in [false, true] {
        let pair = opposed(&pool, author, one, [0.9, 0.9], "supports").await;
        undecided(
            &pool,
            author,
            (pair[0], "claim"),
            pair[1],
            "contradicts",
            reject,
        )
        .await;
        let pair = opposed(&pool, author, one, [0.9, 0.9], "contradicts").await;
        lapse(&pool, one, pair[1]).await;
        undecided(&pool, author, (one, "paper"), pair[1], "asserts", reject).await;
    }
    // Claims of two papers, or of one whose assertion is no longer in force.
    let across = opposed(&pool, author, one, [0.9, 0.9], "contradicts").await;
    lapse(&pool, one, across[1]).await;
    asserts(&pool, two, across[1]).await;
    // A retired and a compound claim, on either side.
    let mut retired = Vec::new();
    for side in [0, 1] {
        let gone = opposed(&pool, author, one, [0.9, 0.9], "contradicts").await;
        retired.push(gone[side]);
        let compound = opposed(&pool, author, one, [0.9, 0.9], "contradicts").await;
        let atom = fixture::seed_public_claim(&pool, author, &format!("opposed atom {side}")).await;
        corroborates(&pool, compound[side], atom, "decomposes_to").await;
    }
    sqlx::query("UPDATE claims SET is_current = false WHERE id = ANY($1)")
        .bind(&retired)
        .execute(&pool)
        .await
        .unwrap();

    // Hidden from the viewer, one thing at a time: the edge's source claim, its
    // target claim, the edge, the paper's assertion, the paper itself.
    let secret = opposed(&pool, author, one, [0.9, 0.9], "contradicts").await;
    let secret_target = opposed(&pool, author, one, [0.9, 0.9], "contradicts").await;
    let mut tx = pool.begin().await.unwrap();
    // The edges stay PUBLIC (the tenancy triggers would have moved them), so
    // only the claim filters hide these pairs.
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = ANY($1)")
        .bind(vec![secret[0], secret_target[1]])
        .bind(theirs)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let quiet = opposed(&pool, author, one, [0.9, 0.9], "supports").await;
    let quiet_edge = corroborates(&pool, quiet[1], quiet[0], "contradicts").await;
    hide_edge(&pool, quiet_edge, theirs).await;
    let unsaid = opposed(&pool, author, one, [0.9, 0.9], "contradicts").await;
    lapse(&pool, one, unsaid[0]).await;
    let whispered = asserts(&pool, one, unsaid[0]).await;
    hide_edge(&pool, whispered, theirs).await;
    let own_paper = paper(&pool, "10.1/screen-private", Some(theirs)).await;
    let drafted = opposed(&pool, author, own_paper, [0.9, 0.9], "contradicts").await;
    sqlx::query(
        "UPDATE edges SET visibility = 'public', \
                owner_group_id = '00000000-0000-0000-0000-000000000000', \
                co_owner_group_id = NULL \
          WHERE source_id = $1",
    )
    .bind(own_paper)
    .execute(&pool)
    .await
    .unwrap();

    let v = viewer.to_string();
    let args = [
        "hallucination-screen",
        "contradictions",
        "--viewer",
        v.as_str(),
        "--run-date",
        "2026-01-05",
    ];
    let before = write_counts(&pool).await;
    let first = run_with(&args, &dsn);
    assert_eq!(first.code, 0, "{}", first.show());
    let mut tied = [sorted(tie_a), sorted(tie_b)];
    tied.sort();
    assert_eq!(
        listed_pairs(&first.stdout),
        vec![
            sorted(top),
            sorted(refuted),
            sorted(twice),
            tied[0],
            tied[1]
        ],
        "{}",
        first.show()
    );
    let doc: serde_json::Value = serde_json::from_str(first.stdout.trim()).unwrap();
    assert_eq!(doc["check"], "contradictions");
    assert_eq!(doc["check_number"], 2);
    assert_eq!(doc["run_date"], "2026-01-05");
    assert_eq!(doc["viewer"], v.as_str());
    assert_eq!(doc["count"], 5);
    assert!((doc["pairs"][0]["excess"].as_f64().unwrap() - 0.8).abs() < 1e-9);
    assert_eq!(
        doc["pairs"][1]["relationships"],
        serde_json::json!(["refutes"])
    );
    assert_eq!(
        doc["pairs"][2]["relationships"],
        serde_json::json!(["contradicts", "refutes"])
    );
    assert_eq!(
        doc["pairs"][2]["papers"],
        serde_json::json!(["10.1/screen-one", "10.1/screen-two"])
    );

    // Move rows' tuples (an unrelated column), then run again.
    sqlx::query("UPDATE claims SET updated_at = now() + interval '1 hour' WHERE id = ANY($1)")
        .bind(vec![top[0], tie_a[1]])
        .execute(&pool)
        .await
        .unwrap();
    let second = run_with(&args, &dsn);
    assert_eq!(first.stdout, second.stdout, "two runs are byte-identical");
    assert_eq!(
        write_counts(&pool).await,
        before,
        "the screen writes nothing"
    );

    // The author reads the private claim, edge, assertion and paper, so all
    // five pairs are listed for it: the viewer filters alone hid them.
    let a = author.to_string();
    let run = run_with(
        &["hallucination-screen", "contradictions", "--viewer", &a],
        &dsn,
    );
    assert_eq!(run.code, 0, "{}", run.show());
    let got = listed_pairs(&run.stdout);
    for pair in [secret, secret_target, quiet, unsaid, drafted] {
        assert!(got.contains(&sorted(pair)), "{pair:?}: {}", run.show());
    }
    assert_eq!(got.len(), 10, "{}", run.show());

    drop_login(&pool, &login).await;
}

/// A document's rows in two scopes are one paper: a claim the public row
/// asserts and one the group's own row asserts are a pair for a member, and
/// not for a viewer who cannot read the group's row.
#[sqlx::test(migrations = "../../migrations")]
async fn contradictions_matches_a_documents_rows_across_scopes(pool: PgPool) {
    let (login, dsn) = maintenance_login(&pool).await;
    let (outsider, _) = fixture::seed_agent_with_group(&pool, "scope-outsider").await;
    let (member, group) = fixture::seed_agent_with_group(&pool, "scope-member").await;
    let public_row = paper(&pool, "10.1/screen-scopes", None).await;
    let group_row = paper(&pool, "10.1/screen-scopes", Some(group)).await;
    let pair = opposed(&pool, member, public_row, [0.9, 0.9], "contradicts").await;
    lapse(&pool, public_row, pair[1]).await;
    asserts(&pool, group_row, pair[1]).await;

    for (who, want) in [(member, vec![sorted(pair)]), (outsider, vec![])] {
        let who = who.to_string();
        let run = run_with(
            &["hallucination-screen", "contradictions", "--viewer", &who],
            &dsn,
        );
        assert_eq!(run.code, 0, "{}", run.show());
        assert_eq!(listed_pairs(&run.stdout), want, "{}", run.show());
    }
    drop_login(&pool, &login).await;
}

/// The screen reads in one READ ONLY, REPEATABLE READ transaction. Here
/// `papers` answers in no other, so the report itself is the proof.
#[sqlx::test(migrations = "../../migrations")]
async fn contradictions_reads_in_a_read_only_transaction(pool: PgPool) {
    let (login, dsn) = maintenance_login(&pool).await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "contra-read-only").await;
    let one = paper(&pool, "10.1/screen-read-only", None).await;
    let pair = opposed(&pool, author, one, [0.9, 0.9], "contradicts").await;
    for sql in [
        "ALTER TABLE papers RENAME TO papers_stored",
        "CREATE FUNCTION read_only_here() RETURNS boolean LANGUAGE plpgsql VOLATILE AS $$ BEGIN \
           IF current_setting('transaction_read_only') <> 'on' \
              OR current_setting('transaction_isolation') <> 'repeatable read' THEN \
             RAISE EXCEPTION 'not a read-only snapshot'; END IF; RETURN true; END $$",
        "CREATE VIEW papers AS SELECT * FROM papers_stored WHERE read_only_here()",
        "GRANT SELECT ON papers TO epigraph_maintenance",
    ] {
        sqlx::query(sql).execute(&pool).await.expect(sql);
    }
    let elsewhere = sqlx::query("SELECT id FROM papers").fetch_all(&pool).await;
    assert!(elsewhere.is_err(), "PREMISE: an ordinary read is refused");

    let a = author.to_string();
    let run = run_with(
        &["hallucination-screen", "contradictions", "--viewer", &a],
        &dsn,
    );
    drop_login(&pool, &login).await;
    assert_eq!(run.code, 0, "{}", run.show());
    assert_eq!(listed_pairs(&run.stdout), vec![sorted(pair)]);
}
