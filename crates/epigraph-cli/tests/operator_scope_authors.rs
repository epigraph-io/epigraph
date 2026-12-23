//! `epigraph-operator scope-authors` and `reverse-scope-authors` (backlog
//! 34864fb5), driven through the real binary against a `#[sqlx::test]`
//! database migrated 001 -> head, on a REAL `NOSUPERUSER` login in
//! `epigraph_maintenance`.
//!
//! The nodes are made by the calls the ingest makes, and
//! `the_next_ingest_of_the_group_finds_the_node` asks the lookup its document
//! walk uses.

mod viewer_fixture;

use epigraph_crypto::did_key::did_key_for_author;
use epigraph_db::visibility::Viewer;
use epigraph_db::{AgentRepository, INGEST_WRITTEN_SETTING};
use sqlx::PgPool;
use std::path::{Path, PathBuf};
use std::process::Command;
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-operator");
const DSN_ENV: &str = "EPIGRAPH_OPERATOR_MAINTENANCE_DSN";
const WORLD: Uuid = Uuid::nil();
const ORCID: &str = "0000-0002-1825-0097";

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
    let role = format!("scope_maint_{}", Uuid::new_v4().simple());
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

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("operator-scope-authors-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&d).expect("scratch dir");
    d.join(name)
}

fn p(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

fn name_key(name: &str) -> [u8; 32] {
    did_key_for_author(None, name).1
}

/// A public author node, made by the call the document ingest makes.
async fn author(pool: &PgPool, name: &str) -> Uuid {
    author_under(pool, name, name_key(name)).await
}

async fn author_under(pool: &PgPool, name: &str, key: [u8; 32]) -> Uuid {
    let mut conn = pool.acquire().await.expect("acquire");
    let agent = epigraph_core::Agent::new(key, Some(name.to_string()));
    AgentRepository::create_seed_derived_conn(&mut conn, &agent)
        .await
        .expect("author node")
        .id
        .into()
}

async fn paper(pool: &PgPool, visibility: &str, owner: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO papers (doi, title, visibility, owner_group_id) \
         VALUES ($1, 'A Synthetic Preprint', $2, $3) RETURNING id",
    )
    .bind(format!("10.5555/{}", Uuid::new_v4()))
    .bind(visibility)
    .bind(owner)
    .fetch_one(pool)
    .await
    .expect("paper")
}

/// `agent -authored-> paper`, with the ingest's record of the author.
async fn authored(pool: &PgPool, agent: Uuid, paper: Uuid, record: serde_json::Value) -> Uuid {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT set_config($1, 'on', true)")
        .bind(INGEST_WRITTEN_SETTING)
        .execute(&mut *tx)
        .await
        .expect("declare");
    let id = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'agent', $2, 'paper', 'authored', \
                 jsonb_build_object('ingest_written', $3::jsonb)) RETURNING id",
    )
    .bind(agent)
    .bind(paper)
    .bind(record)
    .fetch_one(&mut *tx)
    .await
    .expect("authored");
    tx.commit().await.expect("commit");
    id
}

fn by_name(name: &str) -> serde_json::Value {
    serde_json::json!({ "tool": "ingest_document", "author_name": name })
}

/// Every agent row, every edge tuple and the audit count: what a run that
/// writes nothing leaves as it was.
async fn state(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT 'a ' || id || coalesce(scope_group_id::text, '-') || encode(public_key, 'hex') \
                || coalesce(encode(scoped_name_key, 'hex'), '-') FROM agents \
         UNION ALL SELECT 'e ' || id || visibility || owner_group_id \
                || coalesce(co_owner_group_id::text, '-') FROM edges \
         UNION ALL SELECT 's ' || count(*) FROM security_events \
                    WHERE event_type LIKE 'author.scope%' ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("state")
}

type NodeRow = (Option<Uuid>, Option<Vec<u8>>, Vec<u8>, String);

async fn node(pool: &PgPool, id: Uuid) -> NodeRow {
    sqlx::query_as(
        "SELECT scope_group_id, scoped_name_key, public_key, key_kind::text FROM agents \
          WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("node")
}

async fn reads(pool: &PgPool, agent: Uuid, table: &str, id: Uuid) -> bool {
    let v = Viewer::resolve(pool, agent).await.expect("viewer");
    let groups = v
        .group_bind()
        .expect("scoped viewer")
        .iter()
        .map(Uuid::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!("SELECT count(*) FROM {table} WHERE id = $1");
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        sqlx::query(
            "SELECT set_config('epigraph.group_ids', $1, false), \
                    set_config('epigraph.writable_group_ids', '', false), \
                    set_config('epigraph.principal_id', $2, false)",
        )
        .bind(&groups)
        .bind(agent.to_string())
        .execute(&mut *conn)
        .await
        .expect("stamp");
        let n: i64 = sqlx::query_scalar(&sql)
            .bind(id)
            .fetch_one(&mut *conn)
            .await
            .expect("read");
        (conn, n == 1)
    })
    .await
}

fn apply_args<'a>(group: &'a str, count: &'a str, manifest: &'a Path) -> Vec<&'a str> {
    vec![
        "scope-authors",
        "--group",
        group,
        "--apply",
        "--confirm-count",
        count,
        "--manifest-out",
        p(manifest),
        "--reason",
        "fixture",
    ]
}

/// The dry run writes nothing and names every node with its reason and no
/// author's name; the apply narrows exactly the nodes only the group uses; the
/// reversal puts them back.
#[sqlx::test(migrations = "../../migrations")]
async fn only_the_nodes_one_group_uses_are_narrowed_and_reversed(pool: PgPool) {
    let (member, g) = fixture::seed_agent_with_group(&pool, "scope-g").await;
    let (stranger, h) = fixture::seed_agent_with_group(&pool, "scope-h").await;
    let mine = paper(&pool, "group", g).await;
    let theirs = paper(&pool, "group", h).await;
    let public = paper(&pool, "public", WORLD).await;

    let own = author(&pool, "Isolde Farthing").await;
    let own_edge = authored(&pool, own, mine, by_name("isolde_farthing")).await;
    let known = author(&pool, "Bertram Oakes").await;
    let record = serde_json::json!({
        "tool": "ingest_document", "author_orcid": ORCID, "author_spelling": "Bertram Oakes"
    });
    authored(&pool, known, mine, record).await;
    let shared = author(&pool, "Cedany Thorne").await;
    authored(&pool, shared, mine, by_name("cedany_thorne")).await;
    authored(&pool, shared, theirs, by_name("cedany_thorne")).await;
    let published = author(&pool, "Ludo Marsh").await;
    authored(&pool, published, mine, by_name("ludo_marsh")).await;
    authored(&pool, published, public, by_name("ludo_marsh")).await;
    let principal = author(&pool, "Wynne Calloway").await;
    authored(&pool, principal, mine, by_name("wynne_calloway")).await;
    fixture::seed_public_claim(&pool, principal, "a claim of its own").await;
    let organization = author(&pool, "org:Thornbury Institute").await;
    authored(&pool, organization, mine, by_name("orgthornbury_institute")).await;
    let two = author(&pool, "Piers Holloway").await;
    for orcid in [ORCID, "0000-0001-5109-3700"] {
        let record = serde_json::json!({ "tool": "ingest_document", "author_orcid": orcid });
        let doc = paper(&pool, "group", g).await;
        authored(&pool, two, doc, record).await;
    }
    let had = author(&pool, "Sabine Rook").await;
    authored(&pool, had, mine, by_name("sabine_rook")).await;
    let groups_own: Uuid = {
        let mut conn = pool.acquire().await.expect("acquire");
        AgentRepository::create_group_author_conn(
            &mut conn,
            g,
            &name_key("Sabine Rook"),
            "Sabine Rook",
        )
        .await
        .expect("the group's own node")
    };
    // From before the ingest recorded an author's identity, made under an ORCID.
    let by_orcid = did_key_for_author(Some("0000-0001-5109-3700"), "").1;
    let unrecorded = author_under(&pool, "Tamsin Quill", by_orcid).await;
    let no_record = serde_json::json!({ "tool": "ingest_document" });
    authored(&pool, unrecorded, mine, no_record).await;
    // Not a candidate: nothing of g names it.
    let elsewhere = author(&pool, "Hollis Vane").await;
    authored(&pool, elsewhere, theirs, by_name("hollis_vane")).await;

    let (role, dsn) = maintenance_login(&pool).await;
    let group = g.to_string();
    let before = state(&pool).await;
    let dry = run_with(&["scope-authors", "--group", &group], &dsn);
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert_eq!(state(&pool).await, before, "the dry run writes nothing");
    assert!(
        dry.stdout.contains("to_narrow: 2 node(s)"),
        "{}",
        dry.show()
    );
    for id in [own, known] {
        assert!(
            dry.stdout.contains(&format!("narrow: node {id}")),
            "{}",
            dry.show()
        );
    }
    for (id, why) in [
        (shared, "1 edge(s) or row(s) outside the group name it"),
        (published, "1 edge(s) or row(s) outside the group name it"),
        (principal, "it is a principal (the author of a claim)"),
        (organization, "it is an organization"),
        (two, "it is recorded under 2 ORCIDs"),
        (unrecorded, "its key is not its name's"),
        (had, &*format!("the group already has node {groups_own}")),
    ] {
        assert!(
            dry.stdout.contains(&format!("LEFT: node {id}: {why}")),
            "{why}\n{}",
            dry.show()
        );
    }
    assert!(!dry.stdout.contains(&elsewhere.to_string()));

    // A wrong count, a missing reason: nothing is written, no manifest.
    let refused = scratch("refused.jsonl");
    let r = run_with(&apply_args(&group, "3", &refused), &dsn);
    assert_eq!(r.code, 1, "{}", r.show());
    let r = run_with(&["scope-authors", "--group", &group, "--apply"], &dsn);
    assert_eq!(r.code, 1, "{}", r.show());
    let world = WORLD.to_string();
    let r = run_with(&["scope-authors", "--group", &world], &dsn);
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(!refused.exists());
    assert_eq!(state(&pool).await, before);

    assert!(reads(&pool, stranger, "agents", own).await, "public before");
    let manifest = scratch("run.jsonl");
    let r = run_with(&apply_args(&group, "2", &manifest), &dsn);
    assert_eq!(r.code, 0, "{}", r.show());
    let (scope, scoped_key, public_key, kind) = node(&pool, own).await;
    assert_eq!((scope, kind.as_str()), (Some(g), "seed-derived"));
    assert_eq!(
        scoped_key.as_deref(),
        Some(
            blake3::hash(b"epigraph:author-name:isolde_farthing")
                .as_bytes()
                .as_slice()
        )
    );
    assert_ne!(
        public_key,
        name_key("Isolde Farthing"),
        "no derived key left"
    );
    assert_eq!(
        node(&pool, known).await.1.as_deref(),
        Some(did_key_for_author(Some(ORCID), "").1.as_slice()),
        "an author with an ORCID is kept under it"
    );
    for id in [
        shared,
        published,
        principal,
        organization,
        two,
        had,
        unrecorded,
        elsewhere,
    ] {
        assert_eq!(node(&pool, id).await.0, None, "{id} stays public");
    }
    assert!(!reads(&pool, stranger, "agents", own).await);
    assert!(!reads(&pool, stranger, "edges", own_edge).await);
    assert!(reads(&pool, member, "agents", own).await);
    assert!(reads(&pool, member, "edges", own_edge).await);

    // The manifest is the group's own data; the output and the audit row name
    // no author.
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&manifest)
        .expect("manifest")
        .permissions();
    assert_eq!(mode.mode() & 0o777, 0o600);
    let text = std::fs::read_to_string(&manifest).expect("manifest");
    let audit: String = sqlx::query_scalar(
        "SELECT string_agg(details::text, '') FROM security_events \
          WHERE event_type = 'author.scope'",
    )
    .fetch_one(&pool)
    .await
    .expect("one audit row");
    assert!(audit.contains(&own.to_string()));
    for out in [&dry.stdout, &r.stdout, &text, &audit] {
        for name in [
            "arthing", "Oakes", "Thorne", "Marsh", "Calloway", "hornbury", "Quill",
        ] {
            assert!(!out.contains(name), "{name} in {out}");
        }
    }
    assert!(!audit.contains(&hex::encode(name_key("Isolde Farthing"))));

    // The rule holds on a second look: nothing is left to do.
    let again = run_with(&["scope-authors", "--group", &group], &dsn);
    assert!(
        again.stdout.contains("to_narrow: 0 node(s)"),
        "{}",
        again.show()
    );

    // Reversal: dry, then for real, with one node changed since.
    let after = state(&pool).await;
    let r = run_with(&["reverse-scope-authors", "--manifest", p(&manifest)], &dsn);
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(state(&pool).await, after, "the dry reversal rolls back");
    author(&pool, "Bertram Oakes").await;
    let r = run_with(
        &[
            "reverse-scope-authors",
            "--manifest",
            p(&manifest),
            "--apply",
        ],
        &dsn,
    );
    assert_eq!(r.code, 3, "{}", r.show());
    assert!(
        r.stdout.contains(&format!("KEPT: node {known}")),
        "another node took its key: {}",
        r.show()
    );
    let (scope, scoped_key, public_key, _) = node(&pool, own).await;
    assert_eq!((scope, scoped_key), (None, None));
    assert_eq!(public_key, name_key("Isolde Farthing"));
    assert_eq!(node(&pool, known).await.0, Some(g));
    assert!(reads(&pool, stranger, "agents", own).await);
    assert!(
        !reads(&pool, stranger, "edges", own_edge).await,
        "the edge lies on the group's paper"
    );
    drop_login(&pool, &role).await;
}

/// `--limit` bounds a run; the next one takes the rest. An edge the narrowing
/// changed is in the manifest with its old tenancy.
#[sqlx::test(migrations = "../../migrations")]
async fn a_limited_run_leaves_the_rest_for_the_next(pool: PgPool) {
    let (_, g) = fixture::seed_agent_with_group(&pool, "limit-g").await;
    let doc = paper(&pool, "group", g).await;
    let mut edges = Vec::new();
    for name in ["Limit One", "Limit Two", "Limit Three"] {
        let n = author(&pool, name).await;
        edges.push(
            authored(
                &pool,
                n,
                doc,
                serde_json::json!({"tool": "ingest_document"}),
            )
            .await,
        );
    }
    // As edges from before the paper had an owner: public.
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL session_replication_role = 'replica'")
        .execute(&mut *tx)
        .await
        .expect("no triggers");
    sqlx::query(
        "UPDATE edges SET visibility = 'public', owner_group_id = $2, co_owner_group_id = NULL \
          WHERE id = ANY($1)",
    )
    .bind(&edges)
    .bind(WORLD)
    .execute(&mut *tx)
    .await
    .expect("old public edges");
    tx.commit().await.expect("commit");

    let (role, dsn) = maintenance_login(&pool).await;
    let group = g.to_string();
    let scoped = |pool: PgPool| async move {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM agents WHERE scope_group_id = $1")
            .bind(g)
            .fetch_one(&pool)
            .await
            .expect("count")
    };
    for (count, limit, so_far) in [("2", "2", 2), ("1", "2", 3)] {
        let manifest = scratch("limited.jsonl");
        let mut args = apply_args(&group, count, &manifest);
        args.extend(["--limit", limit]);
        let r = run_with(&args, &dsn);
        assert_eq!(r.code, 0, "{}", r.show());
        assert_eq!(scoped(pool.clone()).await, so_far);
        let text = std::fs::read_to_string(&manifest).expect("manifest");
        assert_eq!(
            text.matches(r#""visibility":"public""#).count().to_string(),
            count,
            "each edge's old tenancy: {text}"
        );
    }
    let public: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE id = ANY($1) AND visibility = 'public'",
    )
    .bind(&edges)
    .fetch_one(&pool)
    .await
    .expect("edges");
    assert_eq!(public, 0);
    drop_login(&pool, &role).await;
}

/// A run waits for an edge being written, and then counts it: the edge another
/// group writes to the node before the run takes its lock refuses the run.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_in_flight_is_counted(pool: PgPool) {
    let (_, g) = fixture::seed_agent_with_group(&pool, "race-g").await;
    let (_, h) = fixture::seed_agent_with_group(&pool, "race-h").await;
    let node_id = author(&pool, "Race Case").await;
    let mine = paper(&pool, "group", g).await;
    let theirs = paper(&pool, "group", h).await;
    authored(&pool, node_id, mine, by_name("race_case")).await;
    let (role, dsn) = maintenance_login(&pool).await;

    let mut tx = pool.begin().await.expect("begin");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'agent', $2, 'paper', 'authored')",
    )
    .bind(node_id)
    .bind(theirs)
    .execute(&mut *tx)
    .await
    .expect("uncommitted edge");
    let manifest = scratch("race.jsonl");
    let args: Vec<String> = apply_args(&g.to_string(), "1", &manifest)
        .into_iter()
        .chain(["--lock-timeout", "60s"])
        .map(str::to_string)
        .collect();
    let run = tokio::task::spawn_blocking(move || {
        run_with(&args.iter().map(String::as_str).collect::<Vec<_>>(), &dsn)
    });
    for _ in 0..600 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted \
                              AND relation = 'public.edges'::regclass)",
        )
        .fetch_one(&pool)
        .await
        .expect("locks");
        if waiting {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    tx.commit().await.expect("commit the edge");
    let r = run.await.expect("run");
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(
        r.stderr.contains("changed while the run took its locks"),
        "{}",
        r.show()
    );
    assert_eq!(node(&pool, node_id).await.0, None);
    assert!(!manifest.exists());
    drop_login(&pool, &role).await;
}

/// After the run, the lookup of the group's next ingest (`GroupAuthor::node_in`
/// is the walk's own) finds the narrowed nodes, so it makes no second ones.
#[sqlx::test(migrations = "../../migrations")]
async fn the_next_ingest_of_the_group_finds_the_node(pool: PgPool) {
    use epigraph_service::ingest::GroupAuthor;
    let (_, g) = fixture::seed_agent_with_group(&pool, "next-g").await;
    let doc = paper(&pool, "group", g).await;
    // One name per kind of key: exact, and not (a letter the key drops).
    let mut made = Vec::new();
    for name in ["Orla Penhaligon", "Eva M\u{fc}ller"] {
        let n = author(&pool, name).await;
        authored(
            &pool,
            n,
            doc,
            serde_json::json!({"tool": "ingest_document"}),
        )
        .await;
        made.push((name, n));
    }
    let (role, dsn) = maintenance_login(&pool).await;
    let manifest = scratch("next.jsonl");
    let r = run_with(&apply_args(&g.to_string(), "2", &manifest), &dsn);
    assert_eq!(r.code, 0, "{}", r.show());
    let mut conn = pool.acquire().await.expect("acquire");
    for (name, n) in made {
        let found = GroupAuthor::new(name, None)
            .node_in(&mut conn, g)
            .await
            .expect("lookup");
        assert_eq!(found, Some(n), "{name}");
    }
    drop_login(&pool, &role).await;
}
