//! `epigraph-operator factor-audit` and `factor-audit-reverse` (backlog
//! f92af2fe), driven through the real binary against a `#[sqlx::test]`
//! database migrated 001 -> head.
//!
//! # The fixture
//!
//! Eight public claims and claim-to-claim edges of several relationships
//! (`supports`, `contradicts`, `corroborates`, `specializes`, `enables`, and a
//! cross-source matcher `corroborates` carrying its own score). Every edge's
//! factor is minted by the real edge INSERT trigger; nothing in a correct row
//! is hand-written. Then one row per class is FORGED the way a pre-217
//! application session could have forged it (an UPDATE or an INSERT on
//! `factors`), and one decomposition row (`X_decomposes_to`) that the verb must
//! never touch.
//!
//! The binary runs on a NOSUPERUSER login in `epigraph_maintenance`, the role
//! the operator binary connects as in production: the deletes, the
//! regeneration's mint, the reverse's re-insert and the audit rows are proved
//! writable by that role with no migration. The fixture itself is seeded on
//! the superuser pool.

mod viewer_fixture;

use sqlx::PgPool;
use std::path::{Path, PathBuf};
use std::process::Command;
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-operator");
const DSN_ENV: &str = "EPIGRAPH_OPERATOR_MAINTENANCE_DSN";
const ALL: &str = "A,A2,B,C1,C2,C3,D,D2,E";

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

/// A NOSUPERUSER login in `epigraph_maintenance`: `(role, dsn)`. The test
/// drops the role ([`drop_login`]) when it is done.
async fn maintenance_login(pool: &PgPool) -> (String, String) {
    let url = fixture::database_url_for(pool).await;
    let role = format!("factor_audit_maint_{}", Uuid::new_v4().simple());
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

fn run_op(dsn: &str, args: &[&str]) -> Run {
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

fn scratch_dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("operator-factor-audit-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&d).expect("scratch dir");
    d
}

/// A dry run (`apply = None`) or an apply of the reviewed dry run.
fn audit(dsn: &str, operator: Uuid, classes: &str, out: &Path, apply: Option<&Path>) -> Run {
    audit_with(dsn, operator, classes, out, apply, &[])
}

/// [`audit`] with more options.
fn audit_with(
    dsn: &str,
    operator: Uuid,
    classes: &str,
    out: &Path,
    apply: Option<&Path>,
    extra: &[&str],
) -> Run {
    let op = operator.to_string();
    let mut args = vec![
        "factor-audit",
        "--class",
        classes,
        "--operator",
        &op,
        "--manifest-out",
        out.to_str().unwrap(),
        "--sample",
        "10",
    ];
    if let Some(reviewed) = apply {
        args.extend([
            "--apply",
            "--reviewed",
            reviewed.to_str().unwrap(),
            "--ruling",
            "test ruling: repair the forged factors by class",
            "--reason",
            "pre-217 factor audit",
        ]);
    }
    args.extend(extra);
    run_op(dsn, &args)
}

fn reverse(dsn: &str, operator: Uuid, manifest: &Path, apply: bool) -> Run {
    reverse_with(dsn, operator, manifest, apply, &[])
}

/// [`reverse`] with more options.
fn reverse_with(dsn: &str, operator: Uuid, manifest: &Path, apply: bool, extra: &[&str]) -> Run {
    let op = operator.to_string();
    let mut args = vec![
        "factor-audit-reverse",
        "--manifest",
        manifest.to_str().unwrap(),
        "--operator",
        &op,
        "--reason",
        "undo the factor audit",
    ];
    if apply {
        args.push("--apply");
    }
    args.extend(extra);
    run_op(dsn, &args)
}

/// Every `factors` row, `to_jsonb(row)::text`, sorted: byte-exact.
async fn factors(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar("SELECT to_jsonb(f)::text FROM factors f ORDER BY id")
        .fetch_all(pool)
        .await
        .expect("read factors")
}

async fn events(pool: &PgPool, event_type: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM security_events WHERE event_type = $1")
        .bind(event_type)
        .fetch_one(pool)
        .await
        .expect("count security events")
}

async fn edge(pool: &PgPool, source: Uuid, target: Uuid, rel: &str, props: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'claim', $2, 'claim', $3, $4::jsonb) RETURNING id",
    )
    .bind(source)
    .bind(target)
    .bind(rel)
    .bind(props)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("seed edge {rel}: {e}"))
}

/// The trigger-minted factor keyed to `edge`: (id, the row's semantic columns
/// as jsonb text: everything but `id` and `created_at`).
async fn factor_of(pool: &PgPool, edge: Uuid) -> (Uuid, String) {
    sqlx::query_as(
        "SELECT id, (to_jsonb(f) - 'id' - 'created_at')::text FROM factors f \
          WHERE properties->>'source_edge_id' = $1::text",
    )
    .bind(edge)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("the trigger's factor of edge {edge}: {e}"))
}

async fn exec(pool: &PgPool, sql: &str, id: Uuid) {
    sqlx::query(sql)
        .bind(id)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
}

async fn forge_factor(pool: &PgPool, vars: [Uuid; 2], props: &str, descr: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO factors (factor_type, variable_ids, potential, description, properties) \
         VALUES ('evidential_support', ARRAY[LEAST($1::uuid, $2::uuid), GREATEST($1::uuid, $2::uuid)], \
                 '{\"strength\": 0.5}'::jsonb, $3, $4::jsonb) RETURNING id",
    )
    .bind(vars[0])
    .bind(vars[1])
    .bind(descr)
    .bind(props)
    .fetch_one(pool)
    .await
    .expect("forge a factor")
}

struct Fx {
    /// The maintenance login the binary runs on: (role, dsn).
    role: String,
    dsn: String,
    operator: Uuid,
    ok: Vec<Uuid>,
    /// (class letter, forged factor id)
    forged: Vec<(&'static str, Uuid)>,
    /// (edge, the trigger's original factor columns) for the C rows.
    regen: Vec<(Uuid, String)>,
    x: Uuid,
    /// The decomposition edge whose (BP-read) factor is C2.
    e_dec: Uuid,
    /// That C2 row: the measurement put it in X (its edge is a decomposition).
    dec: Uuid,
    /// A legacy unkeyed `directional_support` row on a decomposition pair:
    /// BP does not read it (X here), the measurement put it in A.
    x_from_a: Uuid,
    /// An in-force `contradicts` edge on the C1 row's FORGED pair, whose
    /// trigger insert lost the slot to the forged row: factorless once the C1
    /// row is deleted (and not refilled by its regeneration).
    e_freed: Uuid,
    /// The B row's one `bp_messages` row.
    bp_message: Uuid,
}

#[allow(clippy::too_many_lines)]
async fn seed(pool: &PgPool) -> Fx {
    let (role, dsn) = maintenance_login(pool).await;
    let (operator, _) = fixture::seed_human_operator(pool, "operator").await;
    let (author, _) = fixture::seed_agent_with_group(pool, "author").await;
    let mut k = Vec::new();
    for i in 0..8 {
        k.push(fixture::seed_public_claim(pool, author, &format!("factor audit claim {i}")).await);
    }
    let e_ok = edge(pool, k[0], k[1], "supports", "{}").await;
    let e_match = edge(
        pool,
        k[0],
        k[7],
        "corroborates",
        r#"{"source": "cross_source_matcher", "score": 0.42}"#,
    )
    .await;
    let e_c1 = edge(pool, k[0], k[2], "contradicts", "{}").await;
    let e_c2 = edge(pool, k[1], k[2], "corroborates", "{}").await;
    let e_c3 = edge(pool, k[2], k[3], "enables", "{}").await;
    let e_d = edge(pool, k[3], k[4], "supports", "{}").await;
    let e_b = edge(pool, k[4], k[5], "specializes", "{}").await;
    let mut regen = Vec::new();
    for e in [e_c1, e_c2, e_c3] {
        regen.push((e, factor_of(pool, e).await.1));
    }
    let ok = vec![
        factor_of(pool, e_ok).await.0,
        factor_of(pool, e_match).await.0,
    ];

    // PREMISE: every row the trigger minted classifies OK.
    let dir = scratch_dir();
    let r = audit(&dsn, operator, ALL, &dir.join("premise.jsonl"), None);
    assert!(
        r.code == 0 && r.stdout.contains("SELECTED-FACTORS\t0"),
        "PREMISE: the trigger's own factors are all OK: {}",
        r.show()
    );
    std::fs::remove_dir_all(&dir).ok();

    let (c1, _) = factor_of(pool, e_c1).await;
    exec(
        pool,
        &format!(
            "UPDATE factors SET variable_ids = ARRAY[LEAST('{a}'::uuid, '{b}'::uuid), \
             GREATEST('{a}'::uuid, '{b}'::uuid)] WHERE id = $1",
            a = k[0],
            b = k[5]
        ),
        c1,
    )
    .await;
    // A second `contradicts` edge on the forged pair: its trigger insert
    // loses the `(type, pair, frame)` slot to the forged row (ON CONFLICT DO
    // NOTHING), so it has no factor of its own.
    let e_freed = edge(pool, k[5], k[0], "contradicts", "{}").await;
    let freed_has: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM factors WHERE properties->>'source_edge_id' = $1::text",
    )
    .bind(e_freed)
    .fetch_one(pool)
    .await
    .expect("count");
    assert_eq!(freed_has, 0, "PREMISE: the forged C1 row holds its slot");
    let (c2, _) = factor_of(pool, e_c2).await;
    exec(
        pool,
        "UPDATE factors SET factor_type = 'mutual_exclusion', potential = '{}'::jsonb \
          WHERE id = $1",
        c2,
    )
    .await;
    let (c3, _) = factor_of(pool, e_c3).await;
    exec(
        pool,
        "UPDATE factors SET potential = jsonb_set(potential, '{forward_strength}', '0.99') \
          WHERE id = $1",
        c3,
    )
    .await;
    let (d, _) = factor_of(pool, e_d).await;
    exec(
        pool,
        "UPDATE edges SET valid_to = now() - interval '1 day' WHERE id = $1",
        e_d,
    )
    .await;
    let (b, _) = factor_of(pool, e_b).await;
    exec(
        pool,
        &format!(
            "UPDATE factors SET properties = jsonb_set(properties, '{{source_edge_id}}', \
             '\"{}\"') WHERE id = $1",
            Uuid::new_v4()
        ),
        b,
    )
    .await;
    let bp_message: Uuid = sqlx::query_scalar(
        "INSERT INTO bp_messages (direction, factor_id, variable_id, message) \
         VALUES ('factor_to_var', $1, $2, '{\"belief\": 0.5}'::jsonb) RETURNING id",
    )
    .bind(b)
    .bind(k[4])
    .fetch_one(pool)
    .await
    .expect("a BP message of the B row");
    let a = forge_factor(pool, [k[5], k[6]], "{}", "a hand-written factor").await;
    // A framed factor with no source edge (the shape a framed writer leaves):
    // the dry run counts it for the operator's review.
    exec(
        pool,
        "UPDATE factors SET frame_id = (SELECT id FROM frames ORDER BY id LIMIT 1) WHERE id = $1",
        a,
    )
    .await;
    let a2 = forge_factor(
        pool,
        [k[6], k[7]],
        r#"{"source_edge_id": "not-a-uuid"}"#,
        "a hand-written factor",
    )
    .await;
    let e = forge_factor(
        pool,
        [k[1], Uuid::new_v4()],
        "{}",
        "on a claim that is gone",
    )
    .await;
    let x = forge_factor(
        pool,
        [k[3], k[6]],
        r#"{"relationship": "decomposes_to"}"#,
        "a decomposition",
    )
    .await;
    // A factor keyed to a DECOMPOSITION edge whose own key does not say so:
    // BP reads it (its key is not `decomposes_to`), so it is not the
    // decomposition sweep's; type, pair and potential are the old mapping's,
    // so only the edge's relationship makes it a mismatch (C2).
    let e_dec = edge(pool, k[5], k[7], "decomposes_to", "{}").await;
    let dec: Uuid = sqlx::query_scalar(
        "INSERT INTO factors (factor_type, variable_ids, potential, description, properties) \
         SELECT 'directional_support', \
                ARRAY[LEAST(e.source_id, e.target_id), GREATEST(e.source_id, e.target_id)], \
                jsonb_build_object('forward_strength', 0.0::float8, 'reverse_strength', 0.6::float8, \
                                   'source_var', e.source_id::text), \
                format('Auto-generated from supports edge %s', e.id), \
                jsonb_build_object('source_edge_id', e.id, 'relationship', 'supports') \
           FROM edges e WHERE e.id = $1 RETURNING id",
    )
    .bind(e_dec)
    .fetch_one(pool)
    .await
    .expect("forge a factor on a decomposition edge");
    // A legacy row with no key at all, a `directional_support` on a
    // decomposition pair: BP does not read it (`bp_readable_factor_sql`), so
    // it is the sweep's; the measurement, which looked only at keys and
    // edges, counted it as A.
    edge(pool, k[4], k[6], "decomposes_to", "{}").await;
    let x_from_a: Uuid = sqlx::query_scalar(
        "INSERT INTO factors (factor_type, variable_ids, potential, description, properties) \
         VALUES ('directional_support', ARRAY[LEAST($1::uuid, $2::uuid), GREATEST($1::uuid, $2::uuid)], \
                 jsonb_build_object('forward_strength', 0.0::float8, 'reverse_strength', 0.6::float8, \
                                    'source_var', $1::text), \
                 'a legacy decomposition factor', '{}'::jsonb) RETURNING id",
    )
    .bind(k[4])
    .bind(k[6])
    .fetch_one(pool)
    .await
    .expect("forge a legacy decomposition factor");
    Fx {
        role,
        dsn,
        operator,
        ok,
        forged: vec![
            ("A", a),
            ("A2", a2),
            ("B", b),
            ("C1", c1),
            ("C2", c2),
            ("C3", c3),
            ("D", d),
            ("E", e),
            ("C2", dec),
        ],
        regen,
        x,
        e_dec,
        dec,
        x_from_a,
        e_freed,
        bp_message,
    }
}

/// The `record: deleted` line of factor `id` in a manifest.
fn manifest_line(path: &Path, id: Uuid) -> serde_json::Value {
    let text = std::fs::read_to_string(path).expect("read the manifest");
    text.lines()
        .skip(1)
        .map(|l| serde_json::from_str::<serde_json::Value>(l).expect("a manifest line"))
        .find(|v| v["id"] == id.to_string())
        .unwrap_or_else(|| panic!("factor {id} is not in {}", path.display()))
}

fn manifest_header(path: &Path) -> serde_json::Value {
    let text = std::fs::read_to_string(path).expect("read the manifest");
    serde_json::from_str(text.lines().next().expect("a header")).expect("a JSON header")
}

fn line_with(stdout: &str, prefix: &str, needles: &[&str]) -> bool {
    stdout
        .lines()
        .any(|l| l.starts_with(prefix) && needles.iter().all(|n| l.contains(n)))
}

async fn bp_message_exists(pool: &PgPool, id: Uuid) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM bp_messages WHERE id = $1)")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("bp_messages")
}

/// Each forged row is in exactly its class (E taking the row the measurement
/// calls A, reported as `E-FROM`), and every row records the measurement's
/// class: the C2 row on a decomposition edge was the measurement's X
/// (`MEASURED-AS`), and the legacy unkeyed row on a decomposition pair, the
/// measurement's A, is left to the sweep (`X-FROM`). The apply, on a
/// maintenance login, deletes exactly the reviewed rows (their `bp_messages`
/// with them), regenerates each C row's factor as the trigger minted it,
/// leaves the OK and decomposition rows alone, writes one audit row naming
/// both manifests' hashes; a second dry run selects nothing; and the reversal
/// restores the `factors` table byte-for-byte (`bp_messages` are not
/// restored: BP re-derives them).
#[sqlx::test(migrations = "../../migrations")]
#[allow(clippy::too_many_lines)]
async fn factor_audit_repairs_each_class_and_reverses_exactly(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let dry = dir.join("dry.jsonl");
    let before = factors(&pool).await;
    let r = audit(&fx.dsn, fx.operator, ALL, &dry, None);
    assert_eq!(r.code, 0, "{}", r.show());
    for (class, id) in &fx.forged {
        assert!(
            line_with(&r.stdout, &format!("SAMPLE\t{class}"), &[&id.to_string()]),
            "{class} {id}: {}",
            r.show()
        );
    }
    for class in [
        "E_retired_or_missing_claim\t1\tdelete",
        "A_null_source_edge\t1\tdelete",
        "A2_unparseable_source_edge\t1\tdelete",
        "B_dangling_edge\t1\tdelete",
        "C1_pair_mismatch\t1\tdelete and regenerate",
        "C2_type_mismatch\t2\tdelete and regenerate",
        "C3_potential_mismatch\t1\tdelete and regenerate",
        "D_edge_retracted\t1\tdelete",
    ] {
        assert!(
            r.stdout.contains(&format!("CLASS\t{class}")),
            "{class}: {}",
            r.show()
        );
    }
    assert!(
        r.stdout.contains("E-FROM\tA_null_source_edge\t1")
            && r.stdout.contains("WITH-FRAME\tA_null_source_edge\t1")
            && !r.stdout.contains("WITH-FRAME\tB_")
            && r.stdout.contains("SELECTED-FACTORS\t9"),
        "{}",
        r.show()
    );
    // The reconciliation with the measurement, both ways.
    assert!(
        r.stdout
            .contains("MEASURED-AS\tC2_type_mismatch\tX_decomposes_to\t1\t")
            && r.stdout.contains("X-FROM\tA_null_source_edge\t1\t")
            && r.stdout
                .lines()
                .filter(|l| l.starts_with("X-FROM\t"))
                .count()
                == 1
            && r.stdout
                .lines()
                .filter(|l| l.starts_with("MEASURED-AS\t"))
                .count()
                == 1,
        "{}",
        r.show()
    );
    let dec = manifest_line(&dry, fx.dec);
    assert_eq!(dec["class"], "C2_type_mismatch", "{dec}");
    assert_eq!(dec["kit_class"], "X_decomposes_to", "{dec}");
    let c1 = fx.forged.iter().find(|f| f.0 == "C1").unwrap().1;
    let c1_line = manifest_line(&dry, c1);
    assert_eq!(
        c1_line["freed_slot_edges"], 1,
        "the C1 delete frees its forged pair's slot for edge {}, which its regeneration does \
         not refill: {c1_line}",
        fx.e_freed
    );
    // The B row was its edge's own factor with a rewritten key: deleting it
    // leaves that edge factorless too.
    let b_line = manifest_line(&dry, fx.forged.iter().find(|f| f.0 == "B").unwrap().1);
    assert_eq!(b_line["freed_slot_edges"], 1, "{b_line}");
    assert!(
        r.stdout.contains("FREED-SLOT-EDGES\t2\t") && r.stdout.contains("BP-MESSAGES\t1\t"),
        "{}",
        r.show()
    );
    assert!(
        !r.stdout.contains(&fx.x.to_string())
            && !r.stdout.contains(&fx.x_from_a.to_string())
            && !fx.ok.iter().any(|o| r.stdout.contains(&o.to_string())),
        "an OK or decomposition row is never selected: {}",
        r.show()
    );
    assert_eq!(factors(&pool).await, before, "a dry run writes nothing");

    let applied = dir.join("apply.jsonl");
    let e_dec_s = fx.e_dec.to_string();
    let r = audit(&fx.dsn, fx.operator, ALL, &applied, Some(&dry));
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        r.stdout.contains("deleted: 9")
            && r.stdout.contains("regenerated (minted): 3")
            && line_with(&r.stdout, "REGENERATED-NONE\t", &[&e_dec_s]),
        "{}",
        r.show()
    );
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM factors WHERE id = ANY($1)")
        .bind(fx.forged.iter().map(|f| f.1).collect::<Vec<_>>())
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(left, 0, "every reviewed row is deleted");
    assert!(
        !bp_message_exists(&pool, fx.bp_message).await,
        "a deleted factor's BP messages go with it"
    );
    for (e, original) in &fx.regen {
        assert_eq!(
            &factor_of(&pool, *e).await.1,
            original,
            "edge {e}: the regenerated factor is the trigger's own"
        );
    }
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM factors WHERE id = ANY($1)")
        .bind([fx.ok.clone(), vec![fx.x, fx.x_from_a]].concat())
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(kept, 4, "the OK and decomposition rows stay");
    assert_eq!(events(&pool, "operator.factors_audited").await, 1);
    let d: serde_json::Value = sqlx::query_scalar(
        "SELECT details FROM security_events WHERE event_type = 'operator.factors_audited'",
    )
    .fetch_one(&pool)
    .await
    .expect("the audit row");
    let header_line = std::fs::read_to_string(&applied)
        .expect("the apply manifest")
        .lines()
        .next()
        .expect("a header")
        .to_string();
    assert_eq!(
        d["manifest_header_sha256"],
        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(
            header_line.as_bytes()
        )),
        "the audit row names the apply manifest's header: {d}"
    );
    assert_eq!(
        d["reviewed_sha256"],
        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(
            std::fs::read(&dry).expect("the dry manifest")
        )),
        "the audit row names the reviewed manifest: {d}"
    );
    let again = audit(&fx.dsn, fx.operator, ALL, &dir.join("again.jsonl"), None);
    assert!(
        again.code == 0 && again.stdout.contains("SELECTED-FACTORS\t0"),
        "{}",
        again.show()
    );

    let dry_rev = reverse(&fx.dsn, fx.operator, &applied, false);
    assert_eq!(dry_rev.code, 0, "{}", dry_rev.show());
    assert_ne!(
        factors(&pool).await,
        before,
        "a dry reversal writes nothing"
    );
    let rev = reverse(&fx.dsn, fx.operator, &applied, true);
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert_eq!(
        factors(&pool).await,
        before,
        "the reversal restores every factor byte-for-byte"
    );
    assert!(
        !bp_message_exists(&pool, fx.bp_message).await,
        "the reversal does not restore BP messages"
    );
    assert_eq!(events(&pool, "operator.factors_audit_reversed").await, 1);
    std::fs::remove_dir_all(&dir).ok();
    drop_login(&pool, &fx.role).await;
}

/// A selection that changed between the review and the apply (a new dangling
/// factor) is refused before anything is written: no row, no audit row, and
/// no apply manifest.
#[sqlx::test(migrations = "../../migrations")]
async fn factor_audit_apply_refuses_a_selection_that_changed_since_review(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let dry = dir.join("dry.jsonl");
    let r = audit(&fx.dsn, fx.operator, "B", &dry, None);
    assert!(r.stdout.contains("SELECTED-FACTORS\t1"), "{}", r.show());
    let (author, _) = fixture::seed_agent_with_group(&pool, "late author").await;
    let k = [
        fixture::seed_public_claim(&pool, author, "a late claim").await,
        fixture::seed_public_claim(&pool, author, "another late claim").await,
    ];
    forge_factor(
        &pool,
        [k[0], k[1]],
        &format!(r#"{{"source_edge_id": "{}"}}"#, Uuid::new_v4()),
        "a second dangling factor",
    )
    .await;
    let before = factors(&pool).await;
    let applied = dir.join("apply.jsonl");
    let r = audit(&fx.dsn, fx.operator, "B", &applied, Some(&dry));
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(
        r.stderr.contains("not the reviewed dry run's") && r.stderr.contains("1 row(s) added"),
        "{}",
        r.show()
    );
    assert_eq!(factors(&pool).await, before, "nothing is written");
    assert!(!applied.exists(), "no apply manifest");
    assert_eq!(events(&pool, "operator.factors_audited").await, 0);
    std::fs::remove_dir_all(&dir).ok();
    drop_login(&pool, &fx.role).await;
}

/// The operator reviewed the framed A row; before the apply its frame moved
/// (what `epigraph_promote_hypothesis_factors`, open to the application role,
/// does to a factor). It is still the same id in the same class, but not the
/// row that was reviewed: the apply refuses and writes nothing (no row, no
/// manifest, no audit row).
#[sqlx::test(migrations = "../../migrations")]
async fn factor_audit_apply_refuses_a_reviewed_row_that_changed_in_place(pool: PgPool) {
    let fx = seed(&pool).await;
    let a = fx.forged.iter().find(|f| f.0 == "A").unwrap().1;
    let dir = scratch_dir();
    let dry = dir.join("dry.jsonl");
    let r = audit(&fx.dsn, fx.operator, "A", &dry, None);
    assert!(
        r.code == 0
            && r.stdout.contains("SELECTED-FACTORS\t1")
            && r.stdout.contains("WITH-FRAME\tA_null_source_edge\t1"),
        "{}",
        r.show()
    );
    exec(&pool, "UPDATE factors SET frame_id = NULL WHERE id = $1", a).await;
    // PREMISE: the selection by id and class is unchanged.
    let probe = audit(&fx.dsn, fx.operator, "A", &dir.join("probe.jsonl"), None);
    assert!(
        line_with(
            &probe.stdout,
            "SAMPLE\tA_null_source_edge",
            &[&a.to_string()]
        ) && probe.stdout.contains("SELECTED-FACTORS\t1"),
        "PREMISE: {}",
        probe.show()
    );
    let before = factors(&pool).await;
    let applied = dir.join("apply.jsonl");
    let r = audit(&fx.dsn, fx.operator, "A", &applied, Some(&dry));
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(
        r.stderr.contains("changed since the review"),
        "{}",
        r.show()
    );
    assert_eq!(factors(&pool).await, before, "nothing is written");
    assert!(!applied.exists(), "no apply manifest");
    assert_eq!(events(&pool, "operator.factors_audited").await, 0);
    std::fs::remove_dir_all(&dir).ok();
    drop_login(&pool, &fx.role).await;
}

/// A minted factor changed after the apply: the reversal refuses the whole
/// manifest and writes nothing (it restores exactly, or not at all).
#[sqlx::test(migrations = "../../migrations")]
async fn factor_audit_reverse_refuses_when_a_minted_row_changed(pool: PgPool) {
    let fx = seed(&pool).await;
    let dir = scratch_dir();
    let dry = dir.join("dry.jsonl");
    assert_eq!(audit(&fx.dsn, fx.operator, "C3", &dry, None).code, 0);
    let applied = dir.join("apply.jsonl");
    let r = audit(&fx.dsn, fx.operator, "C3", &applied, Some(&dry));
    assert_eq!(r.code, 0, "{}", r.show());
    let (minted, _) = factor_of(&pool, fx.regen[2].0).await;
    exec(
        &pool,
        "UPDATE factors SET description = 'edited since' WHERE id = $1",
        minted,
    )
    .await;
    let before = factors(&pool).await;
    let rev = reverse(&fx.dsn, fx.operator, &applied, true);
    assert_eq!(rev.code, 1, "{}", rev.show());
    assert!(
        rev.stderr.contains("no longer exactly as recorded"),
        "{}",
        rev.show()
    );
    assert_eq!(factors(&pool).await, before, "nothing is written");
    assert_eq!(events(&pool, "operator.factors_audit_reversed").await, 0);
    std::fs::remove_dir_all(&dir).ok();
    drop_login(&pool, &fx.role).await;
}

/// The factor `id`: `(source_edge_id, potential, whole row)`.
async fn factor_row(pool: &PgPool, id: Uuid) -> (String, serde_json::Value, serde_json::Value) {
    sqlx::query_as(
        "SELECT properties->>'source_edge_id', potential, to_jsonb(f) FROM factors f WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("factor {id}: {e}"))
}

async fn retract(pool: &PgPool, edge: Uuid) {
    exec(
        pool,
        "UPDATE edges SET valid_to = now() - interval '1 hour' WHERE id = $1",
        edge,
    )
    .await;
}

/// Backlog fc6578c3. A factor keyed on a retracted edge whose pair has
/// another in-force edge of the same factor type is that edge's only
/// coupling: class D does not select it and a class D apply leaves it, while
/// D still takes a factor whose pair has only edges that couple nothing of
/// its type (a contradiction, a decomposition). Class D2 re-keys it in place
/// (id, frame, `bp_messages` kept) to the in-force edge with that edge's own
/// potential, refuses when the target changed since the review, and reverses
/// exactly.
#[sqlx::test(migrations = "../../migrations")]
#[allow(clippy::too_many_lines)]
async fn factor_audit_rekeys_a_stranded_factor_and_class_d_never_deletes_it(pool: PgPool) {
    let (role, dsn) = maintenance_login(&pool).await;
    let (operator, _) = fixture::seed_human_operator(&pool, "operator").await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "author").await;
    let mut k = Vec::new();
    for i in 0..6 {
        k.push(fixture::seed_public_claim(&pool, author, &format!("stranded claim {i}")).await);
    }
    // Two directional relationships on one pair: one slot, keyed on the first.
    let old = edge(&pool, k[0], k[1], "supports", "{}").await;
    let live = edge(&pool, k[1], k[0], "specializes", "{}").await;
    let (stranded, _) = factor_of(&pool, old).await;
    // A framed factor, stranded the same way.
    let old_framed = edge(&pool, k[2], k[3], "corroborates", "{}").await;
    let live_framed = edge(
        &pool,
        k[3],
        k[2],
        "corroborates",
        r#"{"source": "cross_source_matcher", "score": 0.42}"#,
    )
    .await;
    let (framed, _) = factor_of(&pool, old_framed).await;
    exec(
        &pool,
        "UPDATE factors SET frame_id = (SELECT id FROM frames ORDER BY id LIMIT 1) WHERE id = $1",
        framed,
    )
    .await;
    // Nothing in force on this pair couples as `directional_support`.
    let lone = edge(&pool, k[4], k[5], "supports", "{}").await;
    edge(&pool, k[4], k[5], "decomposes_to", "{}").await;
    edge(&pool, k[5], k[4], "contradicts", "{}").await;
    let (dead, _) = factor_of(&pool, lone).await;
    let keyed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM factors WHERE properties->>'source_edge_id' = ANY($1)",
    )
    .bind(vec![live.to_string(), live_framed.to_string()])
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(keyed, 0, "PREMISE: the in-force edges have no factor");
    for e in [old, old_framed, lone] {
        retract(&pool, e).await;
    }
    let message: Uuid = sqlx::query_scalar(
        "INSERT INTO bp_messages (direction, factor_id, variable_id, message) \
         VALUES ('factor_to_var', $1, $2, '{\"belief\": 0.5}'::jsonb) RETURNING id",
    )
    .bind(stranded)
    .bind(k[0])
    .fetch_one(&pool)
    .await
    .expect("a BP message");
    let before_d = (
        factor_row(&pool, stranded).await,
        factor_row(&pool, framed).await,
    );

    // ---- class D: only the dead one ----
    let dir = scratch_dir();
    let dry = dir.join("d.jsonl");
    let r = audit(&dsn, operator, "D", &dry, None);
    assert!(
        r.code == 0
            && r.stdout.contains("SELECTED-FACTORS\t1\n")
            && r.stdout.contains("FREED-SLOT-EDGES\t0\t")
            && r.stdout
                .contains(&format!("SAMPLE\tD_edge_retracted\t{dead}")),
        "{}",
        r.show()
    );
    let r = audit(&dsn, operator, "D", &dir.join("d-apply.jsonl"), Some(&dry));
    assert!(
        r.code == 0 && r.stdout.contains("deleted: 1"),
        "{}",
        r.show()
    );
    assert_eq!(
        (
            factor_row(&pool, stranded).await,
            factor_row(&pool, framed).await
        ),
        before_d,
        "a class D apply leaves the stranded factors as they were"
    );

    // ---- class D2: the review, then a target that moved ----
    let before = factors(&pool).await;
    let dry = dir.join("d2.jsonl");
    let r = audit(&dsn, operator, "D2", &dry, None);
    assert!(
        r.code == 0
            && r.stdout
                .contains("CLASS\tD2_edge_retracted_pair_live\t2\tre-key")
            && r.stdout
                .contains("MEASURED-AS\tD2_edge_retracted_pair_live\tD_edge_retracted\t2\t")
            && r.stdout
                .contains("REKEY\tsupports -> specializes\t1\t1 with")
            && line_with(
                &r.stdout,
                "WITH-FRAME\tD2_edge_retracted_pair_live\t1\t",
                &["kept"],
            )
            && !r.stdout.contains("before deleting them")
            && r.stdout
                .contains("REKEY\tcorroborates -> corroborates\t1\t1 with")
            && r.stdout.contains("FREED-SLOT-EDGES\t0\t"),
        "{}",
        r.show()
    );
    assert_eq!(factors(&pool).await, before, "a dry run writes nothing");
    assert_eq!(
        manifest_line(&dry, stranded)["rekey_to"],
        live.to_string(),
        "the review names the target"
    );
    retract(&pool, live).await;
    let next = edge(&pool, k[0], k[1], "specializes", "{}").await;
    let refused = dir.join("refused.jsonl");
    let r = audit(&dsn, operator, "D2", &refused, Some(&dry));
    assert!(
        r.code == 1
            && r.stderr
                .contains("1 reviewed factor(s) would be re-keyed to another edge"),
        "{}",
        r.show()
    );
    assert!(!refused.exists(), "no apply manifest");
    assert_eq!(factors(&pool).await, before, "nothing is written");

    // ---- the re-key ----
    let dry = dir.join("d2-again.jsonl");
    assert_eq!(audit(&dsn, operator, "D2", &dry, None).code, 0);
    let applied = dir.join("d2-apply.jsonl");
    let r = audit(&dsn, operator, "D2", &applied, Some(&dry));
    assert!(
        r.code == 0 && r.stdout.contains("deleted: 0") && r.stdout.contains("re-keyed: 2"),
        "{}",
        r.show()
    );
    let (key, potential, row) = factor_row(&pool, stranded).await;
    assert_eq!(key, next.to_string());
    assert_eq!(
        potential,
        serde_json::json!({
            "forward_strength": 0.55, "reverse_strength": 0.15, "source_var": k[0].to_string(),
        }),
        "the in-force edge's own potential"
    );
    assert_eq!(row["properties"]["edge_source_id"], k[0].to_string());
    assert_eq!(row["properties"]["relationship"], "specializes");
    let (key, potential, row) = factor_row(&pool, framed).await;
    assert_eq!(key, live_framed.to_string());
    assert_eq!(potential, serde_json::json!({"strength": 0.42}));
    assert_eq!(
        row["frame_id"], before_d.1 .2["frame_id"],
        "the frame stays"
    );
    assert!(
        bp_message_exists(&pool, message).await,
        "a re-key is in place: the factor's messages stay"
    );
    let again = audit(&dsn, operator, ALL, &dir.join("again.jsonl"), None);
    assert!(
        again.code == 0 && again.stdout.contains("SELECTED-FACTORS\t0\n"),
        "{}",
        again.show()
    );

    let rev = reverse(&dsn, operator, &applied, true);
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert_eq!(
        factors(&pool).await,
        before,
        "the reversal restores every factor byte-for-byte"
    );
    std::fs::remove_dir_all(&dir).ok();
    drop_login(&pool, &role).await;
}

/// Backlog e5d08af5. `--class A --unframed-only` selects the unframed rows of
/// class A alone; an apply without the option its review had (or the other
/// way round) is refused; the framed row stays; the reversal is exact; and no
/// other class takes the option.
#[sqlx::test(migrations = "../../migrations")]
async fn factor_audit_unframed_only_leaves_framed_rows(pool: PgPool) {
    let fx = seed(&pool).await;
    let framed = fx.forged.iter().find(|f| f.0 == "A").unwrap().1;
    let (author, _) = fixture::seed_agent_with_group(&pool, "unframed author").await;
    let k = [
        fixture::seed_public_claim(&pool, author, "an unframed claim").await,
        fixture::seed_public_claim(&pool, author, "another unframed claim").await,
    ];
    let unframed = forge_factor(&pool, k, "{}", "a hand-written unframed factor").await;
    let before = factors(&pool).await;
    let dir = scratch_dir();
    let only = ["--unframed-only"];

    for classes in ["B", "A,B"] {
        let out = dir.join("bad.jsonl");
        let r = audit_with(&fx.dsn, fx.operator, classes, &out, None, &only);
        assert!(
            r.code == 1 && r.stderr.contains("narrows class A alone") && !out.exists(),
            "{classes}: {}",
            r.show()
        );
    }

    let whole = dir.join("whole.jsonl");
    let r = audit(&fx.dsn, fx.operator, "A", &whole, None);
    assert!(r.stdout.contains("SELECTED-FACTORS\t2\n"), "{}", r.show());
    let dry = dir.join("dry.jsonl");
    let r = audit_with(&fx.dsn, fx.operator, "A", &dry, None, &only);
    assert!(
        r.code == 0
            && r.stdout.contains("SELECTED-FACTORS\t1\n")
            && r.stdout.contains("FRAMED-KEPT\tA_null_source_edge\t1\t")
            && r.stdout
                .contains(&format!("SAMPLE\tA_null_source_edge\t{unframed}"))
            && !r.stdout.contains(&framed.to_string()),
        "{}",
        r.show()
    );

    // The option is part of the review, both ways.
    let refused = dir.join("refused.jsonl");
    for (reviewed, extra) in [(&dry, &[][..]), (&whole, &only[..])] {
        let r = audit_with(&fx.dsn, fx.operator, "A", &refused, Some(reviewed), extra);
        assert!(
            r.code == 1
                && r.stderr
                    .contains("the reviewed dry run had --unframed-only"),
            "{}",
            r.show()
        );
        assert!(!refused.exists(), "no apply manifest");
    }
    assert_eq!(factors(&pool).await, before, "nothing is written");

    let applied = dir.join("apply.jsonl");
    let r = audit_with(&fx.dsn, fx.operator, "A", &applied, Some(&dry), &only);
    assert!(
        r.code == 0 && r.stdout.contains("deleted: 1"),
        "{}",
        r.show()
    );
    let left: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM factors WHERE id = ANY($1)")
        .bind(vec![framed, unframed])
        .fetch_all(&pool)
        .await
        .expect("read");
    assert_eq!(left, vec![framed], "the framed row stays");
    let header: serde_json::Value = serde_json::from_str(
        std::fs::read_to_string(&applied)
            .expect("manifest")
            .lines()
            .next()
            .expect("header"),
    )
    .expect("json");
    assert_eq!(header["unframed_only"], true);
    let audited: bool = sqlx::query_scalar(
        "SELECT (details->>'unframed_only')::boolean FROM security_events \
          WHERE event_type = 'operator.factors_audited'",
    )
    .fetch_one(&pool)
    .await
    .expect("the audit row");
    assert!(audited, "the audit row names the narrowing");

    let rev = reverse(&fx.dsn, fx.operator, &applied, true);
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert_eq!(factors(&pool).await, before, "restored byte-for-byte");
    std::fs::remove_dir_all(&dir).ok();
    drop_login(&pool, &fx.role).await;
}

/// Make a committed row a candidate. The state machine only goes the other
/// way (417), so its trigger is off for this one statement.
async fn as_candidate(pool: &PgPool, table: &str, id: Uuid) {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(&format!(
        "UPDATE {table} SET candidate_state = 'candidate' WHERE id = $1"
    ))
    .bind(id)
    .execute(&mut *tx)
    .await
    .expect("candidate row");
    tx.commit().await.unwrap();
}

/// Review of #1422, finding 5: an edge the mint would not couple is no re-key
/// target. Three pairs, each with one other in-force edge, uncommitted in a
/// different way (the edge itself, its source claim, its target claim), so
/// each condition alone decides one pair; the fourth pair is the control.
#[sqlx::test(migrations = "../../migrations")]
async fn factor_audit_never_rekeys_to_an_uncommitted_edge_or_endpoint(pool: PgPool) {
    let (role, dsn) = maintenance_login(&pool).await;
    let (operator, _) = fixture::seed_human_operator(&pool, "operator").await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "author").await;
    let mut rows = Vec::new();
    for case in ["edge", "source", "target", "committed"] {
        let a = fixture::seed_public_claim(&pool, author, &format!("{case} a")).await;
        let b = fixture::seed_public_claim(&pool, author, &format!("{case} b")).await;
        let old = edge(&pool, a, b, "corroborates", "{}").await;
        let other = edge(&pool, b, a, "corroborates", "{}").await;
        let factor = factor_of(&pool, old).await.0;
        retract(&pool, old).await;
        match case {
            "edge" => as_candidate(&pool, "edges", other).await,
            "source" => as_candidate(&pool, "claims", b).await,
            "target" => as_candidate(&pool, "claims", a).await,
            _ => {}
        }
        rows.push((case, factor));
    }
    let dir = scratch_dir();
    let dry = dir.join("candidates.jsonl");
    let r = audit(&dsn, operator, "D,D2", &dry, None);
    assert!(
        r.code == 0
            && r.stdout.contains("FREED-SLOT-EDGES\t0\t")
            && r.stdout.contains("INELIGIBLE-SLOT-EDGES\t3\t"),
        "an edge that can hold no factor loses none: {}",
        r.show()
    );
    for (case, factor) in rows {
        let want = if case == "committed" {
            "D2_edge_retracted_pair_live"
        } else {
            "D_edge_retracted"
        };
        assert_eq!(manifest_line(&dry, factor)["class"], want, "{case}");
    }
    std::fs::remove_dir_all(&dir).ok();
    drop_login(&pool, &role).await;
}

/// Review of #1422, finding 2: a re-key hands the factor to the in-force
/// edge's readers. The dry run counts and names the wider and the narrower
/// ones, the manifest records both edges' visibility and groups, and an apply
/// refuses, writing nothing, when the target's readers changed since the
/// review, whichever way.
#[sqlx::test(migrations = "../../migrations")]
async fn factor_audit_shows_who_reads_a_rekeyed_factor_and_refuses_a_change(pool: PgPool) {
    let (role, dsn) = maintenance_login(&pool).await;
    let (operator, other) = fixture::seed_human_operator(&pool, "operator").await;
    let (author, group) = fixture::seed_agent_with_group(&pool, "author").await;
    let mut rows = Vec::new();
    for (change, from, to) in [
        ("same", "public", "public"),
        ("wider", "group", "public"),
        ("narrower", "public", "group"),
    ] {
        let a = fixture::seed_public_claim(&pool, author, &format!("{change} a")).await;
        let b = fixture::seed_public_claim(&pool, author, &format!("{change} b")).await;
        let old = edge(&pool, a, b, "corroborates", "{}").await;
        let live = edge(&pool, b, a, "corroborates", "{}").await;
        let factor = factor_of(&pool, old).await.0;
        set_readers(&pool, old, from, group).await;
        set_readers(&pool, live, to, group).await;
        retract(&pool, old).await;
        rows.push((change, factor, live, to, old));
    }
    let before = factors(&pool).await;
    let dir = scratch_dir();
    let dry = dir.join("dry.jsonl");
    let r = audit(&dsn, operator, "D2", &dry, None);
    assert_eq!(r.code, 0, "{}", r.show());
    for (change, factor, live, to, _) in &rows {
        assert!(
            r.stdout.contains(&format!("REKEY-READERS\t{change}\t1\t")),
            "{change}: {}",
            r.show()
        );
        assert_eq!(
            r.stdout.contains(&format!(
                "REKEY-READERS-SAMPLE\t{change}\t{factor}\tto edge {live}"
            )),
            *change != "same",
            "{}",
            r.show()
        );
        let line = manifest_line(&dry, *factor);
        assert_eq!(line["readers"]["change"], *change);
        assert_eq!(line["readers"]["to"]["visibility"], *to);
        assert_eq!(line["readers"]["to"]["owner_group_id"], group.to_string());
    }
    assert!(
        r.stdout.contains("REKEY-READERS\tdifferent\t0\t"),
        "{}",
        r.show()
    );

    // Since the review, the target of the first narrows, of the third widens;
    // then the same of the edge the first and the second are keyed on, and
    // that second one goes to another group: still "wider", for others.
    for (changed, was, since, to_group) in [
        (rows[0].2, "public", "group", group),
        (rows[2].2, "group", "public", group),
        (rows[0].4, "public", "group", group),
        (rows[1].4, "group", "public", group),
        (rows[1].4, "group", "group", other),
    ] {
        set_readers(&pool, changed, since, to_group).await;
        let refused = dir.join("refused.jsonl");
        let r = audit(&dsn, operator, "D2", &refused, Some(&dry));
        assert!(
            r.code == 1
                && r.stderr
                    .contains("the visibility or groups of an edge 1 reviewed")
                && !refused.exists(),
            "{since}: {}",
            r.show()
        );
        assert_eq!(factors(&pool).await, before, "nothing is written");
        set_readers(&pool, changed, was, group).await;
    }

    let r = audit(&dsn, operator, "D2", &dir.join("apply.jsonl"), Some(&dry));
    assert!(
        r.code == 0 && r.stdout.contains("re-keyed: 3"),
        "the review's own readers apply: {}",
        r.show()
    );
    std::fs::remove_dir_all(&dir).ok();
    drop_login(&pool, &role).await;
}

async fn set_readers(pool: &PgPool, edge: Uuid, visibility: &str, group: Uuid) {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE edges SET visibility = $2, owner_group_id = $3 WHERE id = $1")
        .bind(edge)
        .bind(visibility)
        .bind(group)
        .execute(&mut *tx)
        .await
        .expect("edge tenancy");
    tx.commit().await.unwrap();
}

/// Review of #1422, finding 7: the edges a delete leaves with no factor are
/// part of the review. An edge written on the row's slot since (its trigger
/// lost the slot to the row) refuses the apply; a new dry run counts and names
/// it, and an apply of THAT review goes ahead.
#[sqlx::test(migrations = "../../migrations")]
async fn factor_audit_refuses_an_edge_stranded_since_the_review(pool: PgPool) {
    let (role, dsn) = maintenance_login(&pool).await;
    let (operator, _) = fixture::seed_human_operator(&pool, "operator").await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "author").await;
    let k = [
        fixture::seed_public_claim(&pool, author, "a slot claim").await,
        fixture::seed_public_claim(&pool, author, "another slot claim").await,
    ];
    let forged = forge_factor(&pool, k, "{}", "a hand-written factor").await;
    let dir = scratch_dir();
    let dry = dir.join("dry.jsonl");
    let r = audit(&dsn, operator, "A", &dry, None);
    assert!(
        r.code == 0 && r.stdout.contains("FREED-SLOT-EDGES\t0\t"),
        "{}",
        r.show()
    );
    let late = edge(&pool, k[0], k[1], "corroborates", "{}").await;
    let before = factors(&pool).await;
    assert_eq!(before.len(), 1, "PREMISE: the new edge lost the slot");
    let refused = dir.join("refused.jsonl");
    let r = audit(&dsn, operator, "A", &refused, Some(&dry));
    assert!(
        r.code == 1 && r.stderr.contains("(freed_slot_edge_ids)") && !refused.exists(),
        "{}",
        r.show()
    );
    assert_eq!(factors(&pool).await, before, "nothing is written");

    let dry = dir.join("dry-again.jsonl");
    let r = audit(&dsn, operator, "A", &dry, None);
    assert!(
        r.code == 0 && r.stdout.contains("FREED-SLOT-EDGES\t1\t"),
        "{}",
        r.show()
    );
    assert_eq!(
        manifest_line(&dry, forged)["freed_slot_edge_ids"],
        serde_json::json!([late.to_string()])
    );
    assert!(r.stdout.contains("UNCOUPLED-EDGES\t0\t"), "{}", r.show());
    let r = audit(&dsn, operator, "A", &dir.join("apply.jsonl"), Some(&dry));
    assert!(
        r.code == 0
            && r.stdout.contains("deleted: 1")
            && r.stdout.contains("UNCOUPLED-EDGES-AFTER\t1\t(0 before)")
            && r.stdout.contains(&format!("UNCOUPLED-NEW\t{late}\t")),
        "{}",
        r.show()
    );
    // No class shows that edge now; the count of uncoupled edges does. An
    // edge that can hold no factor (its claim a candidate) is not in it.
    let c = fixture::seed_public_claim(&pool, author, "a candidate claim").await;
    as_candidate(&pool, "claims", c).await;
    edge(&pool, k[0], c, "corroborates", "{}").await;
    let after = dir.join("after.jsonl");
    let r = audit(&dsn, operator, ALL, &after, None);
    assert!(
        r.code == 0
            && r.stdout.contains("SELECTED-FACTORS\t0\n")
            && r.stdout.contains("FREED-SLOT-EDGES\t0\t")
            && r.stdout.contains("UNCOUPLED-EDGES\t1\t"),
        "{}",
        r.show()
    );
    assert_eq!(
        manifest_header(&after)["uncoupled_edge_ids"],
        serde_json::json!([late.to_string()])
    );

    // Nor is an edge that is no longer in force: this one is counted until
    // it is retracted.
    let d = fixture::seed_public_claim(&pool, author, "a third slot claim").await;
    let gone = edge(&pool, k[0], d, "corroborates", "{}").await;
    let minted = factor_of(&pool, gone).await.0;
    exec(&pool, "DELETE FROM factors WHERE id = $1", minted).await;
    let r = audit(&dsn, operator, ALL, &dir.join("in-force.jsonl"), None);
    assert!(
        r.code == 0 && r.stdout.contains("UNCOUPLED-EDGES\t2\t"),
        "{}",
        r.show()
    );
    retract(&pool, gone).await;
    let after = dir.join("retracted.jsonl");
    let r = audit(&dsn, operator, ALL, &after, None);
    assert!(
        r.code == 0 && r.stdout.contains("UNCOUPLED-EDGES\t1\t"),
        "{}",
        r.show()
    );
    assert_eq!(
        manifest_header(&after)["uncoupled_edge_ids"],
        serde_json::json!([late.to_string()])
    );
    std::fs::remove_dir_all(&dir).ok();
    drop_login(&pool, &role).await;
}

/// `--lock-timeout` and `--statement-timeout` bound a run: a dry run past its
/// statement bound, and an apply waiting on a locked factor, fail and write
/// nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn factor_audit_stops_at_its_timeouts(pool: PgPool) {
    let fx = seed(&pool).await;
    let before = factors(&pool).await;
    let dir = scratch_dir();
    let out = dir.join("slow.jsonl");
    let bound = ["--statement-timeout", "1ms"];
    let r = audit_with(&fx.dsn, fx.operator, "B", &out, None, &bound);
    assert!(
        r.code == 1 && r.stderr.contains("statement timeout") && !out.exists(),
        "{}",
        r.show()
    );

    let dry = dir.join("dry.jsonl");
    assert_eq!(audit(&fx.dsn, fx.operator, "B", &dry, None).code, 0);
    let b = fx.forged.iter().find(|f| f.0 == "B").unwrap().1;
    let mut holder = pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM factors WHERE id = $1 FOR UPDATE")
        .bind(b)
        .execute(&mut *holder)
        .await
        .unwrap();
    let out = dir.join("blocked.jsonl");
    let bound = ["--lock-timeout", "200ms"];
    let r = audit_with(&fx.dsn, fx.operator, "B", &out, Some(&dry), &bound);
    assert!(
        r.code == 1 && r.stderr.contains("lock timeout") && !out.exists(),
        "{}",
        r.show()
    );
    holder.rollback().await.unwrap();
    assert_eq!(factors(&pool).await, before, "nothing is written");
    std::fs::remove_dir_all(&dir).ok();
    drop_login(&pool, &fx.role).await;
}

/// Review of #1422, finding 3: an edge whose transaction is still open when a
/// class D apply starts minted nothing, because the factor to delete holds its
/// slot. The apply waits for that writer (here: past its lock timeout, and
/// writes nothing); once the edge is committed, the factor is that edge's only
/// coupling and the review no longer holds.
#[sqlx::test(migrations = "../../migrations")]
async fn factor_audit_does_not_strand_an_edge_being_written(pool: PgPool) {
    let (role, dsn) = maintenance_login(&pool).await;
    let (operator, _) = fixture::seed_human_operator(&pool, "operator").await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "author").await;
    let a = fixture::seed_public_claim(&pool, author, "a racing claim").await;
    let b = fixture::seed_public_claim(&pool, author, "another racing claim").await;
    let old = edge(&pool, a, b, "corroborates", "{}").await;
    retract(&pool, old).await;
    let before = factors(&pool).await;
    let dir = scratch_dir();
    let dry = dir.join("dry.jsonl");
    let r = audit(&dsn, operator, "D", &dry, None);
    assert!(r.stdout.contains("SELECTED-FACTORS\t1\n"), "{}", r.show());

    let mut writer = pool.begin().await.unwrap();
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'corroborates')",
    )
    .bind(b)
    .bind(a)
    .execute(&mut *writer)
    .await
    .unwrap();
    let out = dir.join("apply.jsonl");
    let bound = ["--lock-timeout", "300ms"];
    let r = audit_with(&dsn, operator, "D", &out, Some(&dry), &bound);
    assert!(
        r.code == 1 && r.stderr.contains("locking edges") && !out.exists(),
        "{}",
        r.show()
    );
    writer.commit().await.unwrap();
    let r = audit(&dsn, operator, "D", &out, Some(&dry));
    assert!(
        r.code == 1 && r.stderr.contains("1 missing") && !out.exists(),
        "{}",
        r.show()
    );
    assert_eq!(factors(&pool).await, before, "nothing is written");
    std::fs::remove_dir_all(&dir).ok();
    drop_login(&pool, &role).await;
}

/// The other order: a writer that starts while an apply is waiting for
/// `edges` is not in the apply's snapshot unless the lock comes before it. The
/// apply blocks on an open writer, which then commits; the apply must see that
/// edge and refuse, not delete the factor.
#[sqlx::test(migrations = "../../migrations")]
async fn factor_audit_sees_the_writer_it_waited_for(pool: PgPool) {
    let (role, dsn) = maintenance_login(&pool).await;
    let (operator, _) = fixture::seed_human_operator(&pool, "operator").await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "author").await;
    let a = fixture::seed_public_claim(&pool, author, "a waited claim").await;
    let b = fixture::seed_public_claim(&pool, author, "another waited claim").await;
    let old = edge(&pool, a, b, "corroborates", "{}").await;
    retract(&pool, old).await;
    let before = factors(&pool).await;
    let dir = scratch_dir();
    let dry = dir.join("dry.jsonl");
    assert_eq!(audit(&dsn, operator, "D", &dry, None).code, 0);

    let mut writer = pool.begin().await.unwrap();
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'corroborates')",
    )
    .bind(b)
    .bind(a)
    .execute(&mut *writer)
    .await
    .unwrap();
    let out = dir.join("apply.jsonl");
    let apply = {
        let (dsn, dry, out) = (dsn.clone(), dry.clone(), out.clone());
        std::thread::spawn(move || {
            let bound = ["--lock-timeout", "60s"];
            audit_with(&dsn, operator, "D", &out, Some(&dry), &bound)
        })
    };
    let mut waiting = false;
    for _ in 0..300 {
        waiting = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted AND mode = 'ShareLock' \
                              AND relation = 'public.edges'::regclass \
                              AND database = (SELECT oid FROM pg_database \
                                               WHERE datname = current_database()))",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        if waiting {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    writer.commit().await.unwrap();
    let r = apply.join().expect("the apply's thread");
    assert!(waiting, "PREMISE: the apply waited: {}", r.show());
    assert!(
        r.code == 1 && r.stderr.contains("1 missing") && !out.exists(),
        "{}",
        r.show()
    );
    assert_eq!(factors(&pool).await, before, "nothing is written");
    std::fs::remove_dir_all(&dir).ok();
    drop_login(&pool, &role).await;
}

/// Re-check of #1422, finding A: a class E factor sits on a retired claim. A
/// writer makes the claim current again and mints for its edge, which finds
/// the slot held. An apply that did not wait would delete the factor and leave
/// the edge, able to couple once the writer commits, with none.
#[sqlx::test(migrations = "../../migrations")]
async fn factor_audit_waits_for_a_claim_being_made_current(pool: PgPool) {
    let (role, dsn) = maintenance_login(&pool).await;
    let (operator, _) = fixture::seed_human_operator(&pool, "operator").await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "author").await;
    let a = fixture::seed_public_claim(&pool, author, "a retired claim").await;
    let b = fixture::seed_public_claim(&pool, author, "its neighbour").await;
    let live = edge(&pool, b, a, "corroborates", "{}").await;
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(a)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let before = factors(&pool).await;
    let dir = scratch_dir();
    let dry = dir.join("dry.jsonl");
    let r = audit(&dsn, operator, "E", &dry, None);
    assert!(r.stdout.contains("SELECTED-FACTORS\t1\n"), "{}", r.show());

    let mut writer = pool.begin().await.unwrap();
    sqlx::query("UPDATE claims SET is_current = true WHERE id = $1")
        .bind(a)
        .execute(&mut *writer)
        .await
        .unwrap();
    let minted = epigraph_db::ClaimRepository::regenerate_superseded_edge_factors_conn(
        &mut writer,
        b,
        &[live],
    )
    .await
    .unwrap();
    assert!(minted.is_empty(), "PREMISE: the factor holds the slot");
    let out = dir.join("apply.jsonl");
    let bound = ["--lock-timeout", "300ms"];
    let r = audit_with(&dsn, operator, "E", &out, Some(&dry), &bound);
    assert!(
        r.code == 1 && r.stderr.contains("locking the factors' claims") && !out.exists(),
        "{}",
        r.show()
    );
    writer.commit().await.unwrap();
    let r = audit(&dsn, operator, "E", &out, Some(&dry));
    assert!(
        r.code == 1 && r.stderr.contains("1 missing") && !out.exists(),
        "{}",
        r.show()
    );
    assert_eq!(factors(&pool).await, before, "nothing is written");
    std::fs::remove_dir_all(&dir).ok();
    drop_login(&pool, &role).await;
}

/// Re-check of #1422, finding D: a reversal waits for an open edge writer and
/// for a locked factor only as long as its bounds, writing nothing past them,
/// and names the edges it leaves with no factor: the regenerated one, which
/// had none before the run either, and one written since on its slot.
#[sqlx::test(migrations = "../../migrations")]
async fn factor_audit_reverse_is_bounded_and_names_the_edges_it_uncouples(pool: PgPool) {
    let fx = seed(&pool).await;
    let original = factors(&pool).await;
    let dir = scratch_dir();
    let (dry, out) = (dir.join("dry.jsonl"), dir.join("apply.jsonl"));
    assert_eq!(audit(&fx.dsn, fx.operator, "C1", &dry, None).code, 0);
    let r = audit(&fx.dsn, fx.operator, "C1", &out, Some(&dry));
    assert_eq!(r.code, 0, "{}", r.show());
    let regenerated = fx.regen[0].0;
    let minted = factor_of(&pool, regenerated).await.0;
    let applied = factors(&pool).await;
    let (source, target): (Uuid, Uuid) =
        sqlx::query_as("SELECT source_id, target_id FROM edges WHERE id = $1")
            .bind(regenerated)
            .fetch_one(&pool)
            .await
            .unwrap();

    let bound = ["--lock-timeout", "300ms"];
    let mut writer = pool.begin().await.unwrap();
    let late: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'contradicts') RETURNING id",
    )
    .bind(target)
    .bind(source)
    .fetch_one(&mut *writer)
    .await
    .unwrap();
    let r = reverse_with(&fx.dsn, fx.operator, &out, true, &bound);
    assert!(
        r.code == 1 && r.stderr.contains("locking edges"),
        "{}",
        r.show()
    );
    writer.commit().await.unwrap();

    let mut holder = pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM factors WHERE id = $1 FOR UPDATE")
        .bind(minted)
        .execute(&mut *holder)
        .await
        .unwrap();
    let r = reverse_with(&fx.dsn, fx.operator, &out, true, &bound);
    assert!(
        r.code == 1 && r.stderr.contains("locking the factors the run minted"),
        "{}",
        r.show()
    );
    holder.rollback().await.unwrap();

    // A writer of one of that factor's claims is waited for as well.
    let mut holder = pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM claims WHERE id = $1 FOR UPDATE")
        .bind(source)
        .execute(&mut *holder)
        .await
        .unwrap();
    let r = reverse_with(&fx.dsn, fx.operator, &out, true, &bound);
    assert!(
        r.code == 1 && r.stderr.contains("locking the factors' claims"),
        "{}",
        r.show()
    );
    holder.rollback().await.unwrap();
    let r = reverse_with(
        &fx.dsn,
        fx.operator,
        &out,
        true,
        &["--statement-timeout", "1ms"],
    );
    assert!(
        r.code == 1 && r.stderr.contains("statement timeout"),
        "{}",
        r.show()
    );
    assert_eq!(factors(&pool).await, applied, "nothing is written");

    let r = reverse(&fx.dsn, fx.operator, &out, true);
    assert!(
        r.code == 0
            && r.stdout.contains(&format!(
                "UNCOUPLED-NEW\t{regenerated}\t(left with no factor, as before the reversed run)"
            ))
            && r.stdout.contains(&format!(
                "UNCOUPLED-NEW\t{late}\t(left with no factor by these writes)"
            ))
            && r.stdout.matches("UNCOUPLED-NEW").count() == 2,
        "{}",
        r.show()
    );
    assert_eq!(factors(&pool).await, original, "restored byte-for-byte");
    std::fs::remove_dir_all(&dir).ok();
    drop_login(&pool, &fx.role).await;
}

/// Re-check of #1422, mutation N1: ONE deleting class is enough for the
/// `edges` lock. A mixed A,D2 apply waits for an open edge writer; D2 alone,
/// which frees no slot, goes ahead beside it.
#[sqlx::test(migrations = "../../migrations")]
async fn factor_audit_locks_edges_for_a_mixed_apply_and_not_for_d2_alone(pool: PgPool) {
    let (role, dsn) = maintenance_login(&pool).await;
    let (operator, _) = fixture::seed_human_operator(&pool, "operator").await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "author").await;
    let mut k = Vec::new();
    for i in 0..4 {
        k.push(fixture::seed_public_claim(&pool, author, &format!("mixed claim {i}")).await);
    }
    let old = edge(&pool, k[0], k[1], "corroborates", "{}").await;
    edge(&pool, k[1], k[0], "corroborates", "{}").await;
    retract(&pool, old).await;
    forge_factor(&pool, [k[0], k[2]], "{}", "a hand-written factor").await;
    let before = factors(&pool).await;
    let dir = scratch_dir();
    let (mixed, alone) = (dir.join("mixed.jsonl"), dir.join("alone.jsonl"));
    for (classes, dry, n) in [("A,D2", &mixed, 2), ("D2", &alone, 1)] {
        let r = audit(&dsn, operator, classes, dry, None);
        assert!(
            r.stdout.contains(&format!("SELECTED-FACTORS\t{n}\n")),
            "{}",
            r.show()
        );
    }

    let mut writer = pool.begin().await.unwrap();
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'corroborates')",
    )
    .bind(k[2])
    .bind(k[3])
    .execute(&mut *writer)
    .await
    .unwrap();
    let bound = ["--lock-timeout", "300ms"];
    let out = dir.join("mixed-apply.jsonl");
    let r = audit_with(&dsn, operator, "A,D2", &out, Some(&mixed), &bound);
    assert!(
        r.code == 1 && r.stderr.contains("locking edges") && !out.exists(),
        "{}",
        r.show()
    );
    assert_eq!(factors(&pool).await, before, "nothing is written");
    let out = dir.join("alone-apply.jsonl");
    let r = audit_with(&dsn, operator, "D2", &out, Some(&alone), &bound);
    assert!(
        r.code == 0 && r.stdout.contains("re-keyed: 1"),
        "{}",
        r.show()
    );
    writer.rollback().await.unwrap();
    std::fs::remove_dir_all(&dir).ok();
    drop_login(&pool, &role).await;
}

/// Re-check of #1422, mutation N2: the review names the edges a delete leaves
/// with no factor, it does not count them. One such edge retracted and another
/// written since is the same number and another review.
#[sqlx::test(migrations = "../../migrations")]
async fn factor_audit_refuses_one_stranded_edge_in_place_of_another(pool: PgPool) {
    let (role, dsn) = maintenance_login(&pool).await;
    let (operator, _) = fixture::seed_human_operator(&pool, "operator").await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "author").await;
    let a = fixture::seed_public_claim(&pool, author, "a swapped claim").await;
    let b = fixture::seed_public_claim(&pool, author, "another swapped claim").await;
    forge_factor(&pool, [a, b], "{}", "a hand-written factor").await;
    let first = edge(&pool, a, b, "corroborates", "{}").await;
    let before = factors(&pool).await;
    let dir = scratch_dir();
    let dry = dir.join("dry.jsonl");
    let r = audit(&dsn, operator, "A", &dry, None);
    assert!(r.stdout.contains("FREED-SLOT-EDGES\t1\t"), "{}", r.show());
    retract(&pool, first).await;
    edge(&pool, b, a, "corroborates", "{}").await;
    let again = audit(&dsn, operator, "A", &dir.join("again.jsonl"), None);
    assert!(
        again.stdout.contains("FREED-SLOT-EDGES\t1\t"),
        "PREMISE: the same number: {}",
        again.show()
    );
    let out = dir.join("apply.jsonl");
    let r = audit(&dsn, operator, "A", &out, Some(&dry));
    assert!(
        r.code == 1 && r.stderr.contains("(freed_slot_edge_ids)") && !out.exists(),
        "{}",
        r.show()
    );
    assert_eq!(factors(&pool).await, before, "nothing is written");
    std::fs::remove_dir_all(&dir).ok();
    drop_login(&pool, &role).await;
}

/// The factor of `edge` (of relationship `rel`) as the mint wrote it before
/// migration 518.
async fn old_mint(pool: &PgPool, edge: Uuid, rel: &str, fwd: f64, rev: f64) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO factors (factor_type, variable_ids, potential, description, properties) \
         SELECT 'directional_support', \
                ARRAY[LEAST(e.source_id, e.target_id), GREATEST(e.source_id, e.target_id)], \
                jsonb_build_object('forward_strength', $3::float8, 'reverse_strength', \
                                   $4::float8, 'source_var', e.source_id::text), \
                format('Auto-generated from %s edge %s', $2::text, e.id), \
                jsonb_build_object('source_edge_id', e.id, 'relationship', $2::text, \
                                   'edge_source_id', e.source_id, 'edge_target_id', e.target_id) \
           FROM edges e WHERE e.id = $1 RETURNING id",
    )
    .bind(edge)
    .bind(rel)
    .bind(fwd)
    .bind(rev)
    .fetch_one(pool)
    .await
    .expect("a factor minted before 518")
}

/// `n` public claims of one author.
async fn public_claims(pool: &PgPool, n: usize) -> Vec<Uuid> {
    let (author, _) = fixture::seed_agent_with_group(pool, "author").await;
    let mut k = Vec::new();
    for i in 0..n {
        k.push(fixture::seed_public_claim(pool, author, &format!("neutral claim {i}")).await);
    }
    k
}

/// Migrations 518 and 572: a `refines`, `derived_from` or `derives_from` edge
/// mints no factor, and one minted before them, with no belief-carrying edge beside its own, is class C2.
/// A dry run writes nothing; the apply deletes them and mints none back; the
/// reversal restores each row. A `DERIVED_FROM` factor is a different
/// relationship's and stays `OK`.
///
/// A neutral edge can hold no factor, so no count may name one as lacking its
/// own: not `UNCOUPLED-EDGES`, nor `FREED-SLOT-EDGES` for one beside a deleted
/// row. Nor is a factor ever re-keyed to one: a retracted `supports` edge's
/// factor with only a `refines` edge beside it is D, as is a retracted
/// `refines` edge's own.
#[sqlx::test(migrations = "../../migrations")]
async fn factor_audit_c2_takes_the_factors_of_neutral_relationships(pool: PgPool) {
    let (role, dsn) = maintenance_login(&pool).await;
    let (operator, _) = fixture::seed_human_operator(&pool, "operator").await;
    let k = public_claims(&pool, 16).await;
    let e_ref = edge(&pool, k[0], k[1], "refines", "{}").await;
    let f_ref = old_mint(&pool, e_ref, "refines", 0.6, 0.2).await;
    // Beside it, a second neutral edge, which had lost the slot to it.
    edge(&pool, k[0], k[1], "derived_from", "{}").await;
    let e_der = edge(&pool, k[2], k[3], "derived_from", "{}").await;
    let f_der = old_mint(&pool, e_der, "derived_from", 0.5, 0.15).await;
    let e_derives = edge(&pool, k[14], k[15], "derives_from", "{}").await;
    let f_derives = old_mint(&pool, e_derives, "derives_from", 0.5, 0.15).await;
    let e_upper = edge(&pool, k[4], k[5], "DERIVED_FROM", "{}").await;
    let (f_upper, _) = factor_of(&pool, e_upper).await;
    let e_sup = edge(&pool, k[6], k[7], "supports", "{}").await;
    let (f_sup, _) = factor_of(&pool, e_sup).await;
    // A neutral edge written since 518: alone on its pair, with no factor.
    edge(&pool, k[8], k[9], "refines", "{}").await;
    let e_gone = edge(&pool, k[10], k[11], "supports", "{}").await;
    let (f_gone, _) = factor_of(&pool, e_gone).await;
    edge(&pool, k[10], k[11], "refines", "{}").await;
    retract(&pool, e_gone).await;
    let e_ref_gone = edge(&pool, k[12], k[13], "refines", "{}").await;
    let f_ref_gone = old_mint(&pool, e_ref_gone, "refines", 0.6, 0.2).await;
    retract(&pool, e_ref_gone).await;
    let before = factors(&pool).await;

    let dir = scratch_dir();
    let dry = dir.join("c2.jsonl");
    let r = audit(&dsn, operator, "C2", &dry, None);
    assert!(
        r.code == 0
            && r.stdout.contains("SELECTED-FACTORS\t3\n")
            && r.stdout.contains("FREED-SLOT-EDGES\t0\t")
            && r.stdout.contains("UNCOUPLED-EDGES\t0\t"),
        "{}",
        r.show()
    );
    assert_eq!(factors(&pool).await, before, "a dry run writes nothing");
    manifest_line(&dry, f_derives);
    manifest_line(&dry, f_ref);
    manifest_line(&dry, f_der);

    let d2 = dir.join("d2.jsonl");
    let r = audit(&dsn, operator, "D2", &d2, None);
    assert!(
        r.code == 0 && r.stdout.contains("SELECTED-FACTORS\t0\n"),
        "no factor is re-keyed to a neutral edge: {}",
        r.show()
    );
    let d = dir.join("d.jsonl");
    let r = audit(&dsn, operator, "D", &d, None);
    assert!(
        r.code == 0 && r.stdout.contains("SELECTED-FACTORS\t2\n"),
        "{}",
        r.show()
    );
    manifest_line(&d, f_gone);
    manifest_line(&d, f_ref_gone);

    let applied = dir.join("c2-apply.jsonl");
    let r = audit(&dsn, operator, "C2", &applied, Some(&dry));
    assert!(
        r.code == 0
            && r.stdout.contains("deleted: 3")
            && r.stdout.contains("UNCOUPLED-EDGES-AFTER\t0\t(0 before)"),
        "{}",
        r.show()
    );
    let mut left: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM factors")
        .fetch_all(&pool)
        .await
        .expect("factors");
    left.sort();
    let mut want = vec![f_upper, f_sup, f_gone, f_ref_gone];
    want.sort();
    assert_eq!(left, want, "all three are deleted and none is minted back");

    let rev = reverse(&dsn, operator, &applied, true);
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert_eq!(factors(&pool).await, before, "the reversal is exact");
    std::fs::remove_dir_all(&dir).ok();
    drop_login(&pool, &role).await;
}

/// A neutral edge's factor minted before 518 or 572 can hold the slot of a parallel
/// `supports` edge, whose only coupling it then is. It is D2, whatever its own
/// class would be (C2, C3, or D once retracted): the apply keeps the row and
/// gives it the `supports` edge's key and potential, so no edge is left
/// without a factor; C2 does not select it; the reversal is exact.
///
/// The same holds for a factor BP reads that is keyed to a `decomposes_to`
/// edge, which mints none either, in force or retracted.
#[sqlx::test(migrations = "../../migrations")]
async fn factor_audit_d2_passes_a_neutral_edges_factor_to_the_parallel_support(pool: PgPool) {
    let (role, dsn) = maintenance_login(&pool).await;
    let (operator, _) = fixture::seed_human_operator(&pool, "operator").await;
    let k = public_claims(&pool, 14).await;
    // (old factor, the `supports` edge that lost its slot to it, its source)
    let mut held = Vec::new();
    // (the old edge, the relationship its factor states, the potential,
    // whether the old edge is retracted)
    for (i, (rel, stated, fwd, rev, gone)) in [
        ("refines", "refines", 0.6, 0.2, false),
        ("derived_from", "derived_from", 0.5, 0.15, false),
        ("derives_from", "derives_from", 0.5, 0.15, false),
        ("refines", "refines", 0.99, 0.2, false), // not the mapping's
        ("refines", "refines", 0.6, 0.2, true),
        ("decomposes_to", "supports", 0.7, 0.15, false),
        ("decomposes_to", "supports", 0.7, 0.15, true),
    ]
    .into_iter()
    .enumerate()
    {
        let (a, b) = (k[2 * i], k[2 * i + 1]);
        let old = edge(&pool, a, b, rel, "{}").await;
        let f = old_mint(&pool, old, stated, fwd, rev).await;
        held.push((f, edge(&pool, a, b, "supports", "{}").await, a));
        if gone {
            retract(&pool, old).await;
        }
    }
    let before = factors(&pool).await;
    assert_eq!(before.len(), 7, "PREMISE: no `supports` edge got a factor");

    let dir = scratch_dir();
    let c2 = dir.join("c2.jsonl");
    let r = audit(&dsn, operator, "C2", &c2, None);
    assert!(
        r.code == 0 && r.stdout.contains("SELECTED-FACTORS\t0\n"),
        "C2 leaves the held slots to D2: {}",
        r.show()
    );

    let dry = dir.join("d2.jsonl");
    let r = audit(&dsn, operator, "D2", &dry, None);
    assert!(
        r.code == 0
            && r.stdout.contains("SELECTED-FACTORS\t7\n")
            && r.stdout.contains("FREED-SLOT-EDGES\t0\t")
            && r.stdout.contains("REKEY\trefines -> supports\t3\t")
            && r.stdout.contains("REKEY\tderived_from -> supports\t1\t")
            && r.stdout.contains("REKEY\tderives_from -> supports\t1\t")
            && r.stdout.contains("REKEY\tsupports -> supports\t2\t"),
        "{}",
        r.show()
    );
    assert_eq!(factors(&pool).await, before, "a dry run writes nothing");
    for (f, e_sup, _) in &held {
        assert_eq!(manifest_line(&dry, *f)["rekey_to"], e_sup.to_string());
    }

    let applied = dir.join("d2-apply.jsonl");
    let r = audit(&dsn, operator, "D2", &applied, Some(&dry));
    assert!(
        r.code == 0
            && r.stdout.contains("deleted: 0")
            && r.stdout.contains("re-keyed: 7")
            && r.stdout.contains("UNCOUPLED-EDGES-AFTER\t0\t(0 before)"),
        "{}",
        r.show()
    );
    for (f, e_sup, source) in &held {
        let (id, _) = factor_of(&pool, *e_sup).await;
        assert_eq!(id, *f, "the row is kept, now the `supports` edge's");
        let potential: serde_json::Value =
            sqlx::query_scalar("SELECT potential FROM factors WHERE id = $1")
                .bind(f)
                .fetch_one(&pool)
                .await
                .expect("potential");
        assert_eq!(
            potential,
            serde_json::json!({"forward_strength": 0.7, "reverse_strength": 0.15,
                               "source_var": source.to_string()})
        );
    }
    let r = audit(&dsn, operator, "C2,C3,D,D2", &dir.join("after.jsonl"), None);
    assert!(
        r.code == 0 && r.stdout.contains("SELECTED-FACTORS\t0\n"),
        "{}",
        r.show()
    );

    let rev = reverse(&dsn, operator, &applied, true);
    assert_eq!(rev.code, 0, "{}", rev.show());
    assert_eq!(factors(&pool).await, before, "the reversal is exact");
    std::fs::remove_dir_all(&dir).ok();
    drop_login(&pool, &role).await;
}

/// Which of several live edges takes a D2 factor. One of the retracted edge's
/// own relationship, in any case, comes before an older one of another. An
/// old `derived_from` factor has no such preference: `DERIVED_FROM` is a
/// different relationship, so the oldest edge takes it.
#[sqlx::test(migrations = "../../migrations")]
async fn factor_audit_d2_prefers_the_same_relationship_but_not_for_a_neutral_edge(pool: PgPool) {
    let (role, dsn) = maintenance_login(&pool).await;
    let (operator, _) = fixture::seed_human_operator(&pool, "operator").await;
    let k = public_claims(&pool, 4).await;
    let e_der = edge(&pool, k[0], k[1], "derived_from", "{}").await;
    let f_der = old_mint(&pool, e_der, "derived_from", 0.5, 0.15).await;
    let e_oldest = edge(&pool, k[0], k[1], "supports", "{}").await;
    edge(&pool, k[0], k[1], "DERIVED_FROM", "{}").await;

    let e_gone = edge(&pool, k[2], k[3], "supports", "{}").await;
    let (f_gone, _) = factor_of(&pool, e_gone).await;
    edge(&pool, k[2], k[3], "enables", "{}").await;
    let e_same = edge(&pool, k[2], k[3], "SUPPORTS", "{}").await;
    retract(&pool, e_gone).await;

    let dir = scratch_dir();
    let dry = dir.join("d2.jsonl");
    let r = audit(&dsn, operator, "D2", &dry, None);
    assert!(
        r.code == 0 && r.stdout.contains("SELECTED-FACTORS\t2\n"),
        "{}",
        r.show()
    );
    assert_eq!(manifest_line(&dry, f_der)["rekey_to"], e_oldest.to_string());
    assert_eq!(manifest_line(&dry, f_gone)["rekey_to"], e_same.to_string());
    std::fs::remove_dir_all(&dir).ok();
    drop_login(&pool, &role).await;
}

/// A link's belief entry in its edge slot, stored directly.
async fn entry(pool: &PgPool, link: Uuid, target: Uuid, retracted: bool) {
    sqlx::query(
        "INSERT INTO mass_functions (claim_id, frame_id, masses, slot_kind, slot_id, retracted_at, \
                                     retracted_by, retract_reason) \
         SELECT $1, f.id, '{\"0\": 0.5, \"0,1\": 0.5}'::jsonb, 'edge', $2, \
                CASE WHEN $3 THEN now() END, \
                CASE WHEN $3 THEN (SELECT agent_id FROM claims WHERE id = $1) END, \
                CASE WHEN $3 THEN 'test' END \
           FROM frames f ORDER BY f.name LIMIT 1",
    )
    .bind(target)
    .bind(link)
    .bind(retracted)
    .execute(pool)
    .await
    .expect("seed a belief entry");
}

/// The audit names the live links that should hold a belief entry of their
/// own and do not, and none of the links that hold one, had one withdrawn, or
/// are due none.
#[sqlx::test(migrations = "../../migrations")]
async fn factor_audit_names_the_links_without_a_belief_entry(pool: PgPool) {
    let (role, dsn) = maintenance_login(&pool).await;
    let (operator, _) = fixture::seed_human_operator(&pool, "operator").await;
    let c = public_claims(&pool, 15).await;
    let source = c[0];
    for believed in [source, c[12]] {
        exec(
            &pool,
            "UPDATE claims SET belief = 0.8, plausibility = 0.9 WHERE id = $1",
            believed,
        )
        .await;
    }
    let missing = edge(&pool, source, c[1], "supports", "{}").await;
    let against = edge(&pool, source, c[2], "CONTRADICTS", "{}").await;
    let held = edge(&pool, source, c[3], "supports", "{}").await;
    entry(&pool, held, c[3], false).await;
    // The same fact again, in the other stored spelling: it is counted.
    let repeat = edge(&pool, source, c[3], "SUPPORTS", "{}").await;
    let withdrawn = edge(&pool, source, c[4], "supports", "{}").await;
    entry(&pool, withdrawn, c[4], true).await;
    let unmoving = edge(
        &pool,
        source,
        c[5],
        "supports",
        r#"{"moves_belief": false}"#,
    )
    .await;
    let retired = edge(&pool, source, c[6], "supports", "{}").await;
    retract(&pool, retired).await;
    let candidate = edge(&pool, source, c[7], "supports", "{}").await;
    as_candidate(&pool, "edges", candidate).await;
    let from_candidate = edge(&pool, c[12], c[13], "supports", "{}").await;
    as_candidate(&pool, "claims", c[12]).await;
    let to_candidate = edge(&pool, source, c[14], "supports", "{}").await;
    as_candidate(&pool, "claims", c[14]).await;
    let to_old = edge(&pool, source, c[8], "supports", "{}").await;
    exec(
        &pool,
        "UPDATE claims SET is_current = false WHERE id = $1",
        c[8],
    )
    .await;
    let neutral = edge(&pool, source, c[9], "relates_to", "{}").await;
    // Its source holds no belief: nothing to pass on yet.
    let beliefless = edge(&pool, c[10], c[11], "supports", "{}").await;

    let dir = scratch_dir();
    let out = dir.join("entries.jsonl");
    let r = audit(&dsn, operator, ALL, &out, None);
    assert_eq!(r.code, 0, "{}", r.show());
    let mut want = vec![missing.to_string(), against.to_string()];
    want.sort();
    assert_eq!(
        manifest_header(&out)["edge_entry_missing_ids"],
        serde_json::json!(want),
        "held={held} withdrawn={withdrawn} unmoving={unmoving} retired={retired} \
         candidate={candidate} from_candidate={from_candidate} to_candidate={to_candidate} \
         repeat={repeat} to_old={to_old} neutral={neutral} beliefless={beliefless}\n{}",
        r.show()
    );
    let line = r
        .stdout
        .lines()
        .find(|l| l.starts_with("EDGE-ENTRIES-MISSING\t"))
        .unwrap_or_else(|| panic!("the count: {}", r.show()));
    assert!(
        line.starts_with("EDGE-ENTRIES-MISSING\t2\t")
            && line.contains(" 1 more are due none")
            && line.contains(" 1 more repeat a link that has one"),
        "{line}"
    );
    std::fs::remove_dir_all(&dir).ok();
    drop_login(&pool, &role).await;
}
