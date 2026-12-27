//! `epigraph-operator merge-authors` (backlog 34864fb5), driven through the
//! real binary against a `#[sqlx::test]` database migrated 001 -> head, on a
//! REAL `NOSUPERUSER` login in `epigraph_maintenance`: the definer's EXECUTE
//! and the tables' privileges are what the verb needs, and a superuser DSN
//! would hide a missing one.

mod viewer_fixture;

use sqlx::PgPool;
use std::process::Command;
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-operator");
const DSN_ENV: &str = "EPIGRAPH_OPERATOR_MAINTENANCE_DSN";

fn run(dsn: &str, args: &[&str]) -> (i32, String) {
    let out = Command::new(BIN)
        .arg("merge-authors")
        .args(args)
        .env("RUST_LOG", "warn")
        .env_remove("DATABASE_URL")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .env(DSN_ENV, dsn)
        .output()
        .expect("spawn epigraph-operator");
    (
        out.status.code().unwrap_or(-1),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

async fn maintenance_login(pool: &PgPool) -> (String, String) {
    let url = fixture::database_url_for(pool).await;
    let role = format!("merge_authors_{}", Uuid::new_v4().simple());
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

/// An author record: a group's own (`Some`) or a public one.
async fn author(pool: &PgPool, name: &str, group: Option<Uuid>) -> Uuid {
    let key = |tag: &str| {
        let mut k = [0u8; 32];
        k[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        k[16..].copy_from_slice(&blake3::hash(tag.as_bytes()).as_bytes()[..16]);
        k.to_vec()
    };
    sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, key_kind, scope_group_id, scoped_name_key) \
         VALUES ($1, $2, 'seed-derived', $3, $4) RETURNING id",
    )
    .bind(key("pk"))
    .bind(name)
    .bind(group)
    .bind(group.map(|_| key("scoped")))
    .fetch_one(pool)
    .await
    .expect("author record")
}

/// (merges in force from `dup` to `canon`, edges naming `dup`, edges naming
/// `canon`, merge audit rows).
async fn state(pool: &PgPool, dup: Uuid, canon: Uuid) -> (i64, i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM agent_merges WHERE merged_agent_id = $1 \
                    AND merged_into = $2 AND basis = 'named' AND reverted_at IS NULL), \
                (SELECT count(*) FROM edges WHERE source_type = 'agent' AND source_id = $1), \
                (SELECT count(*) FROM edges WHERE source_type = 'agent' AND source_id = $2), \
                (SELECT count(*) FROM security_events WHERE event_type = 'author.merged')",
    )
    .bind(dup)
    .bind(canon)
    .fetch_one(pool)
    .await
    .expect("state")
}

/// The dry run says what would happen and writes nothing; `--apply` merges;
/// a second run is refused, and so are a reason that is no code, one id twice
/// and a public duplicate. Mutation: commit in the dry run, or drop the commit
/// under `--apply`.
#[sqlx::test(migrations = "../../migrations")]
async fn merge_authors_previews_applies_and_refuses(pool: PgPool) {
    let (_, group) = fixture::seed_agent_with_group(&pool, "ma-owner").await;
    let canon = author(&pool, "Ada Invented", None).await;
    let dup = author(&pool, "A. Invented", Some(group)).await;
    let paper: Uuid = sqlx::query_scalar(
        "INSERT INTO papers (doi, title, visibility, owner_group_id) \
         VALUES ('10.5555/merge-authors', 'T', 'group', $1) RETURNING id",
    )
    .bind(group)
    .fetch_one(&pool)
    .await
    .expect("paper");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'agent', $2, 'paper', 'authored')",
    )
    .bind(dup)
    .bind(paper)
    .execute(&pool)
    .await
    .expect("edge");
    let (role, dsn) = maintenance_login(&pool).await;
    let (c, d) = (canon.to_string(), dup.to_string());
    let pair = [
        "--canonical",
        &c,
        "--duplicate",
        &d,
        "--reason",
        "author_confirmed",
    ];

    let (code, text) = run(&dsn, &pair);
    assert_eq!(code, 0, "{text}");
    assert!(
        text.contains("DRY RUN") && text.contains("edges moved: 1"),
        "{text}"
    );
    assert_eq!(state(&pool, dup, canon).await, (0, 1, 0, 0), "{text}");

    let (code, text) = run(
        &dsn,
        &["--canonical", &c, "--duplicate", &d, "--reason", " "],
    );
    assert!(code != 0 && text.contains("needs --reason"), "{text}");
    // A text is refused with the codes, and is not repeated.
    let (code, text) = run(
        &dsn,
        &[
            "--canonical",
            &c,
            "--duplicate",
            &d,
            "--reason",
            "as Bo Farrant wrote",
            "--apply",
        ],
    );
    assert!(
        code != 0
            && text.contains("one of: same_orcid, author_confirmed,")
            && !text.contains("Farrant"),
        "{text}"
    );
    let (code, text) = run(
        &dsn,
        &[
            "--canonical",
            &c,
            "--duplicate",
            &c,
            "--reason",
            "same_orcid",
        ],
    );
    assert!(code != 0 && text.contains("two different"), "{text}");
    let (code, text) = run(
        &dsn,
        &[
            "--canonical",
            &d,
            "--duplicate",
            &c,
            "--reason",
            "same_orcid",
            "--apply",
        ],
    );
    assert!(code != 0 && text.contains("AGM07"), "{text}");
    assert_eq!(state(&pool, dup, canon).await, (0, 1, 0, 0), "{text}");

    let mut apply = pair.to_vec();
    apply.push("--apply");
    let (code, text) = run(&dsn, &apply);
    assert!(code == 0 && text.contains("APPLIED"), "{text}");
    assert!(
        text.contains("the reason is one of: different_people, "),
        "{text}"
    );
    assert_eq!(state(&pool, dup, canon).await, (1, 0, 1, 1), "{text}");

    let (code, text) = run(&dsn, &apply);
    assert!(code != 0 && text.contains("AGM06"), "{text}");
    sqlx::query(&format!("DROP ROLE {role}"))
        .execute(&pool)
        .await
        .expect("drop role");
}

/// The verb's reasons, and those of the undo it prints, are the definers'.
/// Mutation: a code added, removed or moved in either list.
#[sqlx::test(migrations = "../../migrations")]
async fn the_reasons_are_the_definers(pool: PgPool) {
    use epigraph_cli::operator::merge_authors::{REASONS, UNDO_REASONS};
    for (verb, here) in [("merge", &REASONS[..]), ("undo", &UNDO_REASONS[..])] {
        let sql: Vec<String> =
            sqlx::query_scalar("SELECT unnest(public.epigraph_author_merge_reasons($1))")
                .bind(verb)
                .fetch_all(&pool)
                .await
                .expect("reasons");
        assert_eq!(sql, here, "{verb}");
    }
}

/// The verb joins two PUBLIC records of one ORCID (517): the dry run writes
/// nothing, `--apply` merges, and without the ORCID on both it is refused. The
/// dry run shows which document gives each ORCID, who wrote it, and that a
/// credit was retracted. Mutation: 503's AGM07; the evidence not printed, or a
/// retracted credit not marked.
#[sqlx::test(migrations = "../../migrations")]
async fn merge_authors_joins_two_public_records_of_one_orcid(pool: PgPool) {
    let canon = author(&pool, "Ada Invented", None).await;
    let dup = author(&pool, "A. Invented", None).await;
    let bare = author(&pool, "Ada I.", None).await;
    let (by, group) = fixture::seed_agent_with_group(&pool, "ma-public").await;
    for (who, tag, orcid) in [
        (canon, "a", Some("0000-0002-1825-0097")),
        (dup, "b", Some("0000-0002-1825-0097")),
        (bare, "c", None),
    ] {
        let mut tx = pool.begin().await.expect("tx");
        sqlx::query("SELECT set_config('epigraph.ingest_written_edge', 'on', true)")
            .execute(&mut *tx)
            .await
            .expect("declare the ingest");
        sqlx::query(
            "WITH p AS (INSERT INTO papers (doi, title, visibility, owner_group_id) \
                        VALUES ('10.5555/ma-public-' || $2, 'T', 'public', $3) RETURNING id) \
             INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                                properties) \
             SELECT $1, 'agent', p.id, 'paper', 'authored', jsonb_build_object('ingest_written', \
                    jsonb_strip_nulls(jsonb_build_object('tool', 'test', 'by', $4::uuid, \
                                                         'author_orcid', $5::text))) FROM p",
        )
        .bind(who)
        .bind(tag)
        .bind(group)
        .bind(by)
        .bind(orcid)
        .execute(&mut *tx)
        .await
        .expect("credit");
        tx.commit().await.expect("commit");
    }
    let (role, dsn) = maintenance_login(&pool).await;
    let (c, d, b) = (canon.to_string(), dup.to_string(), bare.to_string());
    let args = |dup: &str, apply: bool| {
        let mut v: Vec<String> = ["--canonical", &c, "--duplicate", dup, "--reason"]
            .iter()
            .map(ToString::to_string)
            .collect();
        v.push("author_confirmed".into());
        if apply {
            v.push("--apply".into());
        }
        v
    };
    let go = |v: Vec<String>| run(&dsn, &v.iter().map(String::as_str).collect::<Vec<_>>());

    let (code, text) = go(args(&b, true));
    assert!(code != 0 && text.contains("AGM07"), "{text}");
    assert!(text.contains("no document records an ORCID"), "{text}");
    sqlx::query("UPDATE edges SET valid_to = now() WHERE source_id = $1")
        .bind(dup)
        .execute(&pool)
        .await
        .expect("retract");
    let (code, text) = go(args(&d, false));
    assert!(code == 0 && text.contains("DRY RUN"), "{text}");
    for (doc, retracted) in [("a", false), ("b", true)] {
        let line = text
            .lines()
            .find(|l| l.contains(&format!("\"10.5555/ma-public-{doc}\"")))
            .unwrap_or_else(|| panic!("{doc}: {text}"));
        for part in ["0000-0002-1825-0097", "public document", &by.to_string()] {
            assert!(line.contains(part), "{part}: {line}");
        }
        assert_eq!(line.contains("RETRACTED"), retracted, "{line}");
    }
    assert_eq!(state(&pool, dup, canon).await, (0, 1, 1, 0), "{text}");
    let (code, text) = go(args(&d, true));
    assert!(code == 0 && text.contains("APPLIED"), "{text}");
    assert_eq!(state(&pool, dup, canon).await, (1, 0, 2, 1), "{text}");
    sqlx::query(&format!("DROP ROLE {role}"))
        .execute(&pool)
        .await
        .expect("drop role");
}
