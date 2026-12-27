//! The verbs that move claims, edges and author nodes, on a database whose
//! `edges` and `source_artifacts` are older than migration 001, before and
//! after migration 478: a supersession, a share with a team,
//! `epigraph-operator scope-authors` and `retire-repeated-edges`.
//!
//! The database is migrated to head, then 494 and 478 are undone in that
//! order before dropping the column and replacing the table. 478 is then
//! run as it stands in `migrations/`. The migration's own tests are in
//! `epigraph-db/tests/older_tables_478.rs`.

#[path = "viewer_fixture.rs"]
mod viewer_fixture;

use epigraph_core::{ClaimId, TruthValue};
use epigraph_db::ClaimRepository;
use sqlx::PgPool;
use std::process::Command;
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-operator");
const DSN_ENV: &str = "EPIGRAPH_OPERATOR_MAINTENANCE_DSN";

const OLDER_SHAPE: &str = "
    ALTER TABLE public.edges DROP COLUMN prov_type;
    ALTER TABLE public.evidence DROP CONSTRAINT evidence_signature_requires_signer;
    DROP TABLE public.source_artifacts;
    CREATE TABLE public.source_artifacts (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        kind character varying NOT NULL,
        source_type character varying NOT NULL,
        source_id uuid,
        tier character varying NOT NULL DEFAULT 'hot'
    );
    -- What 070 gives the maintenance role on every table it finds.
    GRANT SELECT, INSERT, UPDATE ON public.source_artifacts TO epigraph_maintenance;";

async fn exec(pool: &PgPool, sql: &str) {
    sqlx::raw_sql(sql)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
}

fn repo_file(rel: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel);
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

async fn apply_478(pool: &PgPool) {
    // One transaction, as the migrator runs it.
    let file = repo_file("migrations/478_objects_an_older_table_can_lack.sql");
    exec(pool, &format!("BEGIN; {file}; COMMIT;")).await;
}

/// `(exit code, stdout and stderr)` of one operator command.
async fn operator(pool: &PgPool, args: &[&str]) -> (i32, String) {
    let url = fixture::database_url_for(pool).await;
    let out = Command::new(BIN)
        .args(args)
        .env("RUST_LOG", "warn")
        .env_remove("DATABASE_URL")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .env(DSN_ENV, &url)
        .output()
        .expect("spawn epigraph-operator");
    let text = [out.stdout, out.stderr]
        .iter()
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .collect::<Vec<_>>()
        .join("\n");
    (out.status.code().unwrap_or(-1), text)
}

async fn edge(pool: &PgPool, from: Uuid, to: Uuid, relationship: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', $3) RETURNING id",
    )
    .bind(from)
    .bind(to)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .expect("edge")
}

async fn live(pool: &PgPool, edges: [Uuid; 2]) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM edges WHERE id = ANY($1) AND valid_to IS NULL")
        .bind(edges.to_vec())
        .fetch_one(pool)
        .await
        .expect("live edges")
}

struct Fx {
    author: Uuid,
    home: Uuid,
    team: Uuid,
    /// A claim with a link to carry forward, and that link.
    old: Uuid,
    link: Uuid,
    /// Two private claims of `author`'s, one shared in each stage.
    drafts: [Uuid; 2],
    /// The same `cites` fact twice.
    repeated: [Uuid; 2],
    /// A public author node that only a paper of `home` names.
    node: Uuid,
}

async fn seed(pool: &PgPool) -> Fx {
    let (author, home) = fixture::seed_human_operator(pool, "older-tables").await;
    let team = Uuid::new_v4();
    let key: Vec<u8> = team.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, 'team', 'did:epigraph:test-team:' || $1::text, $2, 'team')",
    )
    .bind(team)
    .bind(&key)
    .execute(pool)
    .await
    .expect("team");
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'admin')",
    )
    .bind(team)
    .bind(author)
    .execute(pool)
    .await
    .expect("membership");
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) \
         SELECT g, 0, 'active' FROM unnest($1::uuid[]) g ON CONFLICT DO NOTHING",
    )
    .bind(vec![home, team])
    .execute(pool)
    .await
    .expect("epochs");

    let old = fixture::seed_public_claim(pool, author, "a claim to correct").await;
    let other = fixture::seed_public_claim(pool, author, "what it supports").await;
    let link = edge(pool, old, other, "supports").await;
    let repeated = [
        edge(pool, other, old, "cites").await,
        edge(pool, other, old, "cites").await,
    ];
    let drafts = [
        fixture::seed_group_claim(pool, author, home, "a first draft").await,
        fixture::seed_group_claim(pool, author, home, "a second draft").await,
    ];

    // The node as the ingest makes it: keyed on its name.
    let name_key = epigraph_crypto::did_key::did_key_for_author(None, "Isolde Farthing").1;
    let node: Uuid = {
        let mut conn = pool.acquire().await.expect("acquire");
        let agent = epigraph_core::Agent::new(name_key, Some("Isolde Farthing".to_string()));
        epigraph_db::AgentRepository::create_seed_derived_conn(&mut conn, &agent)
            .await
            .expect("author node")
            .id
            .into()
    };
    let paper: Uuid = sqlx::query_scalar(
        "INSERT INTO papers (doi, title, visibility, owner_group_id) \
         VALUES ('10.5555/older.tables', 'A Synthetic Preprint', 'group', $1) RETURNING id",
    )
    .bind(home)
    .fetch_one(pool)
    .await
    .expect("paper");
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT set_config($1, 'on', true)")
        .bind(epigraph_db::INGEST_WRITTEN_SETTING)
        .execute(&mut *tx)
        .await
        .expect("declare the ingest");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'agent', $2, 'paper', 'authored', \
                 '{\"ingest_written\": {\"tool\": \"ingest_document\", \
                                        \"author_name\": \"isolde_farthing\"}}')",
    )
    .bind(node)
    .bind(paper)
    .execute(&mut *tx)
    .await
    .expect("authored");
    tx.commit().await.expect("commit");
    Fx {
        author,
        home,
        team,
        old,
        link,
        drafts,
        repeated,
        node,
    }
}

async fn supersede(pool: &PgPool, fx: &Fx) -> Result<Uuid, epigraph_db::DbError> {
    ClaimRepository::supersede(
        pool,
        ClaimId::from_uuid(fx.old),
        "the corrected claim",
        TruthValue::clamped(0.9),
        "a correction",
        epigraph_db::SupersedeActor::new(fx.author, epigraph_db::SupersedeTool::SupersedeClaim),
    )
    .await
    .map(|(new, _)| new)
}

/// Share `claim` with the team as its author, on the application role.
async fn share(pool: &PgPool, fx: &Fx, claim: Uuid) {
    let viewer = epigraph_db::visibility::Viewer::resolve(pool, fx.author)
        .await
        .expect("viewer");
    let csv = |ids: &[Uuid]| {
        ids.iter()
            .map(Uuid::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    let (read, write) = (
        csv(viewer.group_bind().expect("a scoped viewer")),
        csv(viewer.writable_groups()),
    );
    let (author, team) = (fx.author, fx.team);
    let outcome: Vec<String> = fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        sqlx::query(
            "SELECT set_config('epigraph.group_ids', $1, false), \
                    set_config('epigraph.writable_group_ids', $2, false), \
                    set_config('epigraph.principal_id', $3, false)",
        )
        .bind(read)
        .bind(write)
        .bind(author.to_string())
        .execute(&mut *conn)
        .await
        .expect("stamp");
        let out = sqlx::query_scalar(
            "SELECT outcome FROM public.epigraph_share_claims_with_team($1, $2, 'test')",
        )
        .bind(vec![claim])
        .bind(team)
        .fetch_all(&mut *conn)
        .await
        .expect("the share runs");
        (conn, out)
    })
    .await;
    let owner: Uuid = sqlx::query_scalar("SELECT owner_group_id FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("owner");
    assert_eq!(owner, fx.team, "shared: {outcome:?}");
}

/// Before 478 the three verbs that read what is missing fail and write nothing;
/// a share does not read it. After 478 all four do their work.
#[sqlx::test(migrations = "../../migrations")]
async fn the_verbs_work_on_older_tables_once_478_has_run(pool: PgPool) {
    // 494 replaces the principal-reason body that 478's undo checks.
    exec(&pool, &repo_file("docs/runbooks/494-undo.sql")).await;
    exec(&pool, &repo_file("docs/runbooks/478-undo.sql")).await;
    exec(&pool, OLDER_SHAPE).await;
    let fx = seed(&pool).await;
    let scope = |apply: Vec<String>| {
        let mut args = vec![
            "scope-authors".to_string(),
            "--group".into(),
            fx.home.to_string(),
        ];
        args.extend(apply);
        args
    };
    fn strs(args: &[String]) -> Vec<&str> {
        args.iter().map(String::as_str).collect()
    }

    // Before.
    let err = supersede(&pool, &fx)
        .await
        .expect_err("prov_type is missing");
    assert!(err.to_string().contains("prov_type"), "{err}");
    let current: bool = sqlx::query_scalar("SELECT is_current FROM claims WHERE id = $1")
        .bind(fx.old)
        .fetch_one(&pool)
        .await
        .expect("claim");
    assert!(current, "nothing was superseded");
    let cites = ["retire-repeated-edges", "--relationship", "cites"];
    let (code, text) = operator(&pool, &cites).await;
    assert!(code != 0 && text.contains("prov_type"), "{code}: {text}");
    let (code, text) = operator(&pool, &strs(&scope(vec![]))).await;
    assert!(code != 0 && text.contains("agent_id"), "{code}: {text}");
    share(&pool, &fx, fx.drafts[0]).await;

    apply_478(&pool).await;

    // After.
    share(&pool, &fx, fx.drafts[1]).await;
    let (code, text) = operator(&pool, &strs(&scope(vec![]))).await;
    assert_eq!(code, 0, "{text}");
    assert!(
        text.contains(&format!("narrow: node {}", fx.node)),
        "{text}"
    );
    let digest = text
        .lines()
        .find_map(|l| l.strip_prefix("digest: "))
        .unwrap_or_else(|| panic!("no digest: {text}"))
        .to_string();
    let dir = std::env::temp_dir().join(format!("older-tables-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("scratch");
    let manifest = |name: &str| dir.join(name).to_str().expect("utf-8").to_string();
    let apply = [
        "--apply",
        "--confirm-count",
        "1",
        "--confirm-digest",
        &digest,
        "--reason",
        "fixture",
        "--manifest-out",
    ];
    let mut apply: Vec<String> = apply.iter().map(ToString::to_string).collect();
    apply.push(manifest("authors"));
    let (code, text) = operator(&pool, &strs(&scope(apply))).await;
    assert_eq!(code, 0, "{text}");
    let scoped: Option<Uuid> =
        sqlx::query_scalar("SELECT scope_group_id FROM agents WHERE id = $1")
            .bind(fx.node)
            .fetch_one(&pool)
            .await
            .expect("node");
    assert_eq!(scoped, Some(fx.home));

    let (list, edges) = (manifest("list"), manifest("edges"));
    let mut args = cites.to_vec();
    args.extend(["--list-out", &list]);
    let (code, text) = operator(&pool, &args).await;
    assert_eq!(code, 0, "{text}");
    let mut args = cites.to_vec();
    args.extend([
        "--apply",
        "--list",
        &list,
        "--confirm-count",
        "1",
        "--reason",
        "fixture",
        "--manifest-out",
        &edges,
    ]);
    assert_eq!(live(&pool, fx.repeated).await, 2);
    let (code, text) = operator(&pool, &args).await;
    assert_eq!(code, 0, "{text}");
    assert_eq!(live(&pool, fx.repeated).await, 1, "{text}");

    let new = supersede(&pool, &fx).await.expect("the supersession runs");
    let carried: Uuid = sqlx::query_scalar("SELECT source_id FROM edges WHERE id = $1")
        .bind(fx.link)
        .fetch_one(&pool)
        .await
        .expect("link");
    assert_eq!(carried, new, "the link follows the replacement");
}
