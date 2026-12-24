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

/// The digest the dry run prints.
fn digest(group: &str, limit: &str, dsn: &str) -> String {
    let r = run_with(&["scope-authors", "--group", group, "--limit", limit], dsn);
    assert_eq!(r.code, 0, "{}", r.show());
    r.stdout
        .lines()
        .find_map(|l| l.strip_prefix("digest: "))
        .unwrap_or_else(|| panic!("no digest: {}", r.show()))
        .to_string()
}

fn apply_args<'a>(
    group: &'a str,
    count: &'a str,
    digest: &'a str,
    manifest: &'a Path,
) -> Vec<&'a str> {
    vec![
        "scope-authors",
        "--group",
        group,
        "--apply",
        "--confirm-count",
        count,
        "--confirm-digest",
        digest,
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
    let read = digest(&group, "10", &dsn);
    let r = run_with(&apply_args(&group, "3", &read, &refused), &dsn);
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
    let r = run_with(&apply_args(&group, "2", &read, &manifest), &dsn);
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
    assert!(
        r.stdout.contains("agent.registered event stays public"),
        "{}",
        r.show()
    );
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
        let read = digest(&group, limit, &dsn);
        let mut args = apply_args(&group, count, &read, &manifest);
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
    let group = g.to_string();
    let read = digest(&group, "10", &dsn);
    let args: Vec<String> = apply_args(&group, "1", &read, &manifest)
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

/// A run waits for a change of a node that is being written, and then judges
/// the node as it is: one that has become an organization is left.
#[sqlx::test(migrations = "../../migrations")]
async fn a_node_changed_in_flight_is_judged_after_the_change(pool: PgPool) {
    let (_, g) = fixture::seed_agent_with_group(&pool, "flight-g").await;
    let a = author(&pool, "Flight Case").await;
    let mine = paper(&pool, "group", g).await;
    authored(&pool, a, mine, by_name("flight_case")).await;
    let (role, dsn) = maintenance_login(&pool).await;
    let group = g.to_string();
    let read = digest(&group, "10", &dsn);
    let manifest = scratch("flight.jsonl");
    let args: Vec<String> = apply_args(&group, "1", &read, &manifest)
        .into_iter()
        .chain(["--lock-timeout", "60s"])
        .map(str::to_string)
        .collect();
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("UPDATE agents SET labels = ARRAY['organization'] WHERE id = $1")
        .bind(a)
        .execute(&mut *tx)
        .await
        .expect("uncommitted label");
    let run = tokio::task::spawn_blocking(move || {
        run_with(&args.iter().map(String::as_str).collect::<Vec<_>>(), &dsn)
    });
    let mut waits = false;
    for _ in 0..600 {
        waits = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                             WHERE usename = $1 AND wait_event_type = 'Lock')",
        )
        .bind(&role)
        .fetch_one(&pool)
        .await
        .expect("activity");
        if waits || run.is_finished() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    tx.commit().await.expect("commit the label");
    let r = run.await.expect("run");
    assert!(waits, "the run waited for the row: {}", r.show());
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(
        r.stderr.contains("changed while the run took its locks"),
        "{}",
        r.show()
    );
    assert_eq!(node(&pool, a).await.0, None);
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
    let group = g.to_string();
    let read = digest(&group, "10", &dsn);
    let r = run_with(&apply_args(&group, "2", &read, &manifest), &dsn);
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

/// The apply takes the plan that was read and no other of the same size.
#[sqlx::test(migrations = "../../migrations")]
async fn a_changed_plan_of_the_same_size_is_refused(pool: PgPool) {
    let (_, g) = fixture::seed_agent_with_group(&pool, "drift-g").await;
    let (_, h) = fixture::seed_agent_with_group(&pool, "drift-h").await;
    let mine = paper(&pool, "group", g).await;
    let theirs = paper(&pool, "group", h).await;
    let a = author(&pool, "Drift One").await;
    authored(&pool, a, mine, by_name("drift_one")).await;
    let (role, dsn) = maintenance_login(&pool).await;
    let group = g.to_string();
    let read = digest(&group, "10", &dsn);
    // Another group cites a, and the group gains b: still one node.
    authored(&pool, a, theirs, by_name("drift_one")).await;
    let b = author(&pool, "Drift Two").await;
    authored(&pool, b, mine, by_name("drift_two")).await;
    let before = state(&pool).await;
    let manifest = scratch("drift.jsonl");
    let r = run_with(&apply_args(&group, "1", &read, &manifest), &dsn);
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(r.stderr.contains("--confirm-digest is not"), "{}", r.show());
    let mut args = apply_args(&group, "1", &read, &manifest);
    args.retain(|a| *a != "--confirm-digest" && *a != read);
    let r = run_with(&args, &dsn);
    assert_eq!(r.code, 1, "the count alone: {}", r.show());
    assert_eq!(state(&pool).await, before);
    assert!(!manifest.exists());
    let read = digest(&group, "10", &dsn);
    let r = run_with(&apply_args(&group, "1", &read, &manifest), &dsn);
    assert_eq!(r.code, 0, "the plan read again: {}", r.show());
    assert_eq!(node(&pool, b).await.0, Some(g));
    drop_login(&pool, &role).await;
}

/// The default `--limit` is 10. A manifest with fewer nodes than its run
/// confirmed is refused; one without its last line is used, with a warning.
#[sqlx::test(migrations = "../../migrations")]
async fn a_cut_off_manifest_is_refused(pool: PgPool) {
    let (_, g) = fixture::seed_agent_with_group(&pool, "cut-g").await;
    let mine = paper(&pool, "group", g).await;
    for i in 0..11 {
        let a = author(&pool, &format!("Cut Case {i}")).await;
        authored(
            &pool,
            a,
            mine,
            serde_json::json!({"tool": "ingest_document"}),
        )
        .await;
    }
    let (role, dsn) = maintenance_login(&pool).await;
    let group = g.to_string();
    let dry = run_with(&["scope-authors", "--group", &group], &dsn);
    assert!(
        dry.stdout.contains("to_narrow: 10 node(s); 1 more qualify"),
        "{}",
        dry.show()
    );
    let read = digest(&group, "3", &dsn);
    let manifest = scratch("cut.jsonl");
    let mut args = apply_args(&group, "3", &read, &manifest);
    args.extend(["--limit", "3"]);
    let r = run_with(&args, &dsn);
    assert_eq!(r.code, 0, "{}", r.show());
    let text = std::fs::read_to_string(&manifest).expect("manifest");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.last(), Some(&r#"{"committed":true}"#));
    let after = state(&pool).await;
    let reverse = |lines: &[&str]| {
        let path = scratch("part.jsonl");
        std::fs::write(&path, lines.join("\n")).expect("part");
        run_with(
            &["reverse-scope-authors", "--manifest", p(&path), "--apply"],
            &dsn,
        )
    };
    let r = reverse(&lines[..2]);
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(r.stderr.contains("not a complete manifest"), "{}", r.show());
    assert_eq!(state(&pool).await, after, "nothing was done");
    let r = reverse(&lines[..lines.len() - 1]);
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        r.stdout
            .contains("WARNING: the manifest's last line is missing"),
        "{}",
        r.show()
    );
    assert!(r.stdout.contains("3 of 3 recorded"), "{}", r.show());
    drop_login(&pool, &role).await;
}

/// An edge with the tuple its writer declares for it.
async fn declared(
    pool: &PgPool,
    agent: Uuid,
    paper: Uuid,
    owner: Uuid,
    co_owner: Option<Uuid>,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            visibility, owner_group_id, co_owner_group_id) \
         VALUES ($1, 'agent', $2, 'paper', 'authored', 'group', $3, $4) RETURNING id",
    )
    .bind(agent)
    .bind(paper)
    .bind(owner)
    .bind(co_owner)
    .fetch_one(pool)
    .await
    .expect("a declared edge")
}

async fn owners(pool: &PgPool, edge: Uuid) -> (Uuid, Option<Uuid>) {
    sqlx::query_as("SELECT owner_group_id, co_owner_group_id FROM edges WHERE id = $1")
        .bind(edge)
        .fetch_one(pool)
        .await
        .expect("edge")
}

/// An ingest found the node public, waited for the run and then wrote its edge
/// on a row outside the group: the reversal, dry run or not, lists each such
/// edge, says whether it changes it, and exits 3. An edge the group chose to
/// keep private is not one.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_written_after_the_run_is_listed(pool: PgPool) {
    let (_, g) = fixture::seed_agent_with_group(&pool, "late-g").await;
    let (_, h) = fixture::seed_agent_with_group(&pool, "late-h").await;
    let (_, k) = fixture::seed_agent_with_group(&pool, "late-k").await;
    let nobody = Uuid::from_u128(0xdead);
    let mine = paper(&pool, "group", g).await;
    let theirs = paper(&pool, "group", h).await;
    let moved = paper(&pool, "group", h).await;
    let public = paper(&pool, "public", WORLD).await;
    let a = author(&pool, "Late Edge").await;
    let own = authored(&pool, a, mine, by_name("late_edge")).await;
    let (role, dsn) = maintenance_login(&pool).await;
    let group = g.to_string();
    let read = digest(&group, "10", &dsn);
    let manifest = scratch("late.jsonl");
    let r = run_with(&apply_args(&group, "1", &read, &manifest), &dsn);
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(!r.stdout.contains("LATE"), "{}", r.show());

    let on_public = authored(&pool, a, public, by_name("late_edge")).await;
    let on_theirs = authored(&pool, a, theirs, by_name("late_edge")).await;
    let into = credit(&pool, (theirs, "paper"), "mentions", (a, "agent")).await;
    // Declared to h, and then its paper moves to k: no room for h, so it is held.
    let held = declared(&pool, a, moved, h, None).await;
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query(
        "SELECT set_config('epigraph.paper_widening_act', \
                           pg_current_xact_id()::text || ':' || $1::text, true)",
    )
    .bind(moved.to_string())
    .execute(&mut *tx)
    .await
    .expect("406's act");
    sqlx::query("UPDATE papers SET owner_group_id = $2 WHERE id = $1")
        .bind(moved)
        .bind(k)
        .execute(&mut *tx)
        .await
        .expect("the paper moves");
    tx.commit().await.expect("commit");
    // (edge, its owners, whether the reversal changes it, its owners then)
    let late = [
        (on_public, (g, None), false, (g, None)),
        (on_theirs, (g, Some(h)), true, (h, None)),
        (into, (h, Some(g)), true, (h, None)),
        (held, (h, Some(nobody)), true, (h, Some(k))),
    ];
    for (e, now, ..) in late {
        assert_eq!(owners(&pool, e).await, now, "fixture");
    }
    // Not late: the group's private edge to a public agent, two whose writer
    // declared them to the group, and one that everybody reads.
    let other = author(&pool, "Public Colleague").await;
    let not_late = [
        own,
        credit(&pool, (a, "agent"), "knows", (other, "agent")).await,
        declared(&pool, a, public, g, None).await,
        declared(&pool, a, theirs, h, Some(g)).await,
        authored(&pool, a, public, by_name("late_edge")).await,
    ];
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL session_replication_role = 'replica'")
        .execute(&mut *tx)
        .await
        .expect("no triggers");
    sqlx::query("UPDATE edges SET visibility = 'public', owner_group_id = $2 WHERE id = $1")
        .bind(not_late[4])
        .bind(WORLD)
        .execute(&mut *tx)
        .await
        .expect("a public edge");
    tx.commit().await.expect("commit");

    for apply in [false, true] {
        let mut args = vec!["reverse-scope-authors", "--manifest", p(&manifest)];
        if apply {
            args.push("--apply");
        }
        let r = run_with(&args, &dsn);
        assert_eq!(r.code, 3, "{}", r.show());
        for (e, _, changes, _) in late {
            let line = r
                .stdout
                .lines()
                .find(|l| l.starts_with(&format!("LATE: edge {e} ")))
                .unwrap_or_else(|| panic!("{e} is not listed: {}", r.show()));
            assert_eq!(line.contains("takes the group off it"), changes, "{line}");
            assert_eq!(line.contains("No run changes it"), !changes, "{line}");
        }
        for e in not_late {
            assert!(!r.stdout.contains(&e.to_string()), "{e}: {}", r.show());
        }
        assert!(r.stdout.contains("; 4 late edge(s)"), "{}", r.show());
        assert!(r.stdout.contains("0 kept"), "{}", r.show());
    }
    assert_eq!(node(&pool, a).await.0, None, "public again");
    for (e, _, _, then) in late {
        assert_eq!(owners(&pool, e).await, then, "after the reversal");
    }
    drop_login(&pool, &role).await;
}

/// The run itself lists such an edge when it is there at its end. A trigger
/// that writes one as the run's transaction ends stands in for the ingest.
#[sqlx::test(migrations = "../../migrations")]
async fn the_run_lists_an_edge_that_is_late_at_its_end(pool: PgPool) {
    let (_, g) = fixture::seed_agent_with_group(&pool, "end-g").await;
    let mine = paper(&pool, "group", g).await;
    let public = paper(&pool, "public", WORLD).await;
    let a = author(&pool, "Late At End").await;
    authored(&pool, a, mine, by_name("late_at_end")).await;
    sqlx::raw_sql(&format!(
        "CREATE FUNCTION probe_late() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $f$ \
         BEGIN \
           INSERT INTO public.edges (source_id, source_type, target_id, target_type, relationship) \
           VALUES (NEW.id, 'agent', '{public}', 'paper', 'authored'); \
           RETURN NULL; \
         END $f$; \
         CREATE CONSTRAINT TRIGGER probe_late AFTER UPDATE ON agents \
         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION probe_late();"
    ))
    .execute(&pool)
    .await
    .expect("the ingest's stand-in");
    let (role, dsn) = maintenance_login(&pool).await;
    let group = g.to_string();
    let read = digest(&group, "10", &dsn);
    let manifest = scratch("end.jsonl");
    let r = run_with(&apply_args(&group, "1", &read, &manifest), &dsn);
    assert_eq!(r.code, 3, "{}", r.show());
    assert!(r.stdout.contains("APPLIED: 1 node(s)"), "{}", r.show());
    assert_eq!(r.stdout.matches("LATE: edge").count(), 1, "{}", r.show());
    drop_login(&pool, &role).await;
}

/// The reasons to leave a node that need no other group: two names, no name,
/// an organization by label, the author of an earlier node. A workflow of the
/// group makes a candidate too, whatever the case of the relationship.
#[sqlx::test(migrations = "../../migrations")]
async fn a_node_that_is_not_one_known_author_is_left(pool: PgPool) {
    let (_, g) = fixture::seed_agent_with_group(&pool, "left-g").await;
    let mine = paper(&pool, "group", g).await;
    let two = author(&pool, "Two Names").await;
    authored(&pool, two, mine, by_name("two_names")).await;
    let doc = paper(&pool, "group", g).await;
    authored(&pool, two, doc, by_name("two_n_ames")).await;
    let nameless = author(&pool, "Lost Name").await;
    sqlx::query("UPDATE agents SET display_name = NULL WHERE id = $1")
        .bind(nameless)
        .execute(&pool)
        .await
        .expect("no name");
    let no_record = serde_json::json!({ "tool": "ingest_document" });
    authored(&pool, nameless, mine, no_record).await;
    let organization = author(&pool, "Thornbury Works").await;
    authored(&pool, organization, mine, by_name("thornbury_works")).await;
    sqlx::query("UPDATE agents SET labels = ARRAY['organization'] WHERE id = $1")
        .bind(organization)
        .execute(&pool)
        .await
        .expect("label");
    let mut twins = Vec::new();
    for name in ["Bertram Oakes", "B. Oakes"] {
        let n = author(&pool, name).await;
        let record = serde_json::json!({ "tool": "ingest_document", "author_orcid": ORCID });
        authored(&pool, n, mine, record).await;
        twins.push(n);
    }
    twins.sort_unstable();
    let on_plan = author(&pool, "Plan Case").await;
    let plan = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, goal, generation, metadata, visibility, \
                                owner_group_id) \
         VALUES ($1, $2, 'a goal', 0, '{}'::jsonb, 'group', $3)",
    )
    .bind(plan)
    .bind(format!("wf-{plan}"))
    .bind(g)
    .execute(&pool)
    .await
    .expect("workflow");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'agent', $2, 'workflow', 'AUTHORED')",
    )
    .bind(on_plan)
    .bind(plan)
    .execute(&pool)
    .await
    .expect("a workflow's author");

    let (role, dsn) = maintenance_login(&pool).await;
    let r = run_with(&["scope-authors", "--group", &g.to_string()], &dsn);
    assert_eq!(r.code, 0, "{}", r.show());
    for (id, why) in [
        (two, "it is recorded under 2 names"),
        (nameless, "it has no name"),
        (organization, "it is an organization"),
        (twins[1], "an earlier node of this list is the same author"),
    ] {
        assert!(
            r.stdout.contains(&format!("LEFT: node {id}: {why}")),
            "{why}\n{}",
            r.show()
        );
    }
    for id in [twins[0], on_plan] {
        assert!(
            r.stdout.contains(&format!("narrow: node {id}")),
            "{}",
            r.show()
        );
    }
    drop_login(&pool, &role).await;
}

/// A run and a reversal stop at another run's lock, and a run at an ingest's
/// lock on one of its authors. An empty plan and an existing manifest refuse.
#[sqlx::test(migrations = "../../migrations")]
async fn a_run_stops_at_a_lock_an_empty_plan_or_an_old_manifest(pool: PgPool) {
    use epigraph_cli::operator::scope_authors::LOCK_NAME;
    use epigraph_service::ingest::GroupAuthor;
    let (_, g) = fixture::seed_agent_with_group(&pool, "stop-g").await;
    let mine = paper(&pool, "group", g).await;
    let (role, dsn) = maintenance_login(&pool).await;
    let group = g.to_string();
    let manifest = scratch("stop.jsonl");
    let read = digest(&group, "10", &dsn);
    let r = run_with(&apply_args(&group, "0", &read, &manifest), &dsn);
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(r.stderr.contains("no node to narrow"), "{}", r.show());

    let a = author(&pool, "Stop Case").await;
    authored(&pool, a, mine, by_name("stop_case")).await;
    let read = digest(&group, "10", &dsn);
    let mut args = apply_args(&group, "1", &read, &manifest);
    args.extend(["--lock-timeout", "300ms"]);

    let mut tx = pool.begin().await.expect("begin");
    let locks = GroupAuthor::new("stop_case", None).locks(g);
    epigraph_db::IngestAuthorRepository::lock_identities_conn(&mut tx, &locks)
        .await
        .expect("an ingest's lock");
    let r = run_with(&args, &dsn);
    assert_eq!(r.code, 1, "an ingest has the author: {}", r.show());
    assert_eq!(node(&pool, a).await.0, None);
    tx.rollback().await.expect("rollback");

    std::fs::write(&manifest, "kept").expect("an old file");
    let r = run_with(&args, &dsn);
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(r.stderr.contains("never overwritten"), "{}", r.show());
    std::fs::remove_file(&manifest).expect("remove");

    let hold = "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))";
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query(hold)
        .bind(LOCK_NAME)
        .execute(&mut *tx)
        .await
        .expect("another run");
    let r = run_with(&args, &dsn);
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(
        r.stderr.contains("another scope-authors run"),
        "{}",
        r.show()
    );
    tx.rollback().await.expect("rollback");
    let r = run_with(&args, &dsn);
    assert_eq!(r.code, 0, "{}", r.show());

    let mut tx = pool.begin().await.expect("begin");
    sqlx::query(hold)
        .bind(LOCK_NAME)
        .execute(&mut *tx)
        .await
        .expect("another run");
    let back = [
        "reverse-scope-authors",
        "--manifest",
        p(&manifest),
        "--apply",
    ];
    let r = run_with(&back, &dsn);
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(
        r.stderr.contains("another scope-authors run"),
        "{}",
        r.show()
    );
    tx.rollback().await.expect("rollback");
    assert_eq!(node(&pool, a).await.0, Some(g));
    drop_login(&pool, &role).await;
}

/// The reversal takes a node only while its group, its scoped key and its
/// public key are the run's.
#[sqlx::test(migrations = "../../migrations")]
async fn a_node_changed_since_the_run_is_kept(pool: PgPool) {
    let (_, g) = fixture::seed_agent_with_group(&pool, "kept-g").await;
    let (_, h) = fixture::seed_agent_with_group(&pool, "kept-h").await;
    let mine = paper(&pool, "group", g).await;
    let a = author(&pool, "Kept Case").await;
    authored(&pool, a, mine, by_name("kept_case")).await;
    let (role, dsn) = maintenance_login(&pool).await;
    let group = g.to_string();
    let read = digest(&group, "10", &dsn);
    let manifest = scratch("kept.jsonl");
    let r = run_with(&apply_args(&group, "1", &read, &manifest), &dsn);
    assert_eq!(r.code, 0, "{}", r.show());
    let as_run = node(&pool, a).await;
    let set = |scope: Uuid, key: Vec<u8>, public_key: Vec<u8>| {
        let pool = pool.clone();
        async move {
            let mut tx = pool.begin().await.expect("begin");
            sqlx::query("SET LOCAL session_replication_role = 'replica'")
                .execute(&mut *tx)
                .await
                .expect("no triggers");
            sqlx::query(
                "UPDATE agents SET scope_group_id = $2, scoped_name_key = $3, public_key = $4 \
                  WHERE id = $1",
            )
            .bind(a)
            .bind(scope)
            .bind(key)
            .bind(public_key)
            .execute(&mut *tx)
            .await
            .expect("change");
            tx.commit().await.expect("commit");
        }
    };
    let key = as_run.1.clone().expect("scoped key");
    let public_key = as_run.2.to_vec();
    let back = ["reverse-scope-authors", "--manifest", p(&manifest)];
    for (what, scope, k, pk) in [
        ("group", h, key.clone(), public_key.clone()),
        ("scoped key", g, vec![1; 32], public_key.clone()),
        ("public key", g, key.clone(), vec![2; 32]),
    ] {
        set(scope, k, pk).await;
        let r = run_with(&back, &dsn);
        assert_eq!(r.code, 3, "{what}: {}", r.show());
        assert!(
            r.stdout.contains(&format!("KEPT: node {a}")),
            "{what}: {}",
            r.show()
        );
    }
    set(g, key, public_key).await;
    let r = run_with(&back, &dsn);
    assert_eq!(r.code, 0, "as the run left it: {}", r.show());
    drop_login(&pool, &role).await;
}

/// An edge as the workflow ingest and the provenance route write their credits:
/// no ingest record on it.
async fn credit(
    pool: &PgPool,
    (source, source_type): (Uuid, &str),
    relationship: &str,
    (target, target_type): (Uuid, &str),
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, $2, $3, $4, $5, \
                 '{\"role\": \"author\", \"source\": \"workflow_attribution\"}'::jsonb) \
         RETURNING id",
    )
    .bind(source)
    .bind(source_type)
    .bind(target)
    .bind(target_type)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .expect("credit")
}

/// A workflow ingest credits its authors on the claims only. Such a node is
/// listed, narrowed and restored, whichever relationship and direction credits
/// it; one that a public claim or another group's claim credits too is left.
#[sqlx::test(migrations = "../../migrations")]
async fn an_author_credited_only_on_claims_is_narrowed_and_restored(pool: PgPool) {
    let (member, g) = fixture::seed_agent_with_group(&pool, "credit-g").await;
    let (stranger, h) = fixture::seed_agent_with_group(&pool, "credit-h").await;
    let step = fixture::seed_group_claim(&pool, member, g, "a step of g's workflow").await;
    let theirs = fixture::seed_group_claim(&pool, stranger, h, "a step of h's workflow").await;
    let public = fixture::seed_public_claim(&pool, member, "a public claim").await;
    let shown: Uuid = sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, agent_id, truth_value, visibility, \
                             owner_group_id) \
         VALUES ('a claim g published', sha256('a claim g published'), $1, 0.5, 'public', $2) \
         RETURNING id",
    )
    .bind(member)
    .bind(g)
    .fetch_one(&pool)
    .await
    .expect("a public claim that g owns");
    let on = |claim: Uuid| (claim, "claim");
    let by = |agent: Uuid| (agent, "agent");

    let asserted = author(&pool, "Isolde Farthing").await;
    let edge = credit(&pool, by(asserted), "asserts", on(step)).await;
    let authored = author(&pool, "Bertram Oakes").await;
    credit(&pool, by(authored), "AUTHORED", on(step)).await;
    let attributed = author(&pool, "Cedany Thorne").await;
    credit(&pool, on(step), "ATTRIBUTED_TO", by(attributed)).await;

    let with_public = author(&pool, "Ludo Marsh").await;
    let with_theirs = author(&pool, "Piers Holloway").await;
    let organization = author(&pool, "org:Thornbury Institute").await;
    let by_orcid = did_key_for_author(Some(ORCID), "").1;
    let unexplained = author_under(&pool, "Tamsin Quill", by_orcid).await;
    for n in [with_public, with_theirs, organization, unexplained] {
        credit(&pool, by(n), "asserts", on(step)).await;
    }
    credit(&pool, by(with_public), "asserts", on(public)).await;
    credit(&pool, by(with_theirs), "asserts", on(theirs)).await;

    // Not candidates: credited on another group's claim only, on a public claim
    // of g only, by a closed edge, by no crediting relationship; no author node.
    let elsewhere = author(&pool, "Hollis Vane").await;
    credit(&pool, by(elsewhere), "asserts", on(theirs)).await;
    let published = author(&pool, "Sabine Rook").await;
    credit(&pool, by(published), "asserts", on(shown)).await;
    let closed = author(&pool, "Wynne Calloway").await;
    let past = credit(&pool, by(closed), "asserts", on(step)).await;
    sqlx::query("UPDATE edges SET valid_to = now() - interval '1 hour' WHERE id = $1")
        .bind(past)
        .execute(&pool)
        .await
        .expect("close");
    let unrelated = author(&pool, "Odile Penn").await;
    credit(&pool, by(unrelated), "reviewed", on(step)).await;
    credit(&pool, by(member), "asserts", on(step)).await;

    let (role, dsn) = maintenance_login(&pool).await;
    let group = g.to_string();
    let dry = run_with(&["scope-authors", "--group", &group], &dsn);
    assert_eq!(dry.code, 0, "{}", dry.show());
    for id in [asserted, authored, attributed] {
        assert!(
            dry.stdout.contains(&format!("narrow: node {id}")),
            "{}",
            dry.show()
        );
    }
    for (id, why) in [
        (with_public, "1 edge(s) or row(s) outside the group name it"),
        (with_theirs, "1 edge(s) or row(s) outside the group name it"),
        (organization, "it is an organization"),
        (unexplained, "its key is not its name's"),
    ] {
        assert!(
            dry.stdout.contains(&format!("LEFT: node {id}: {why}")),
            "{why}\n{}",
            dry.show()
        );
    }
    for (id, what) in [
        (elsewhere, "another group's claim"),
        (published, "a public claim"),
        (closed, "a closed edge"),
        (unrelated, "no credit"),
        (member, "not an author node"),
    ] {
        assert!(
            !dry.stdout.contains(&id.to_string()),
            "{what}\n{}",
            dry.show()
        );
    }

    let before = node(&pool, asserted).await;
    let read = digest(&group, "10", &dsn);
    let manifest = scratch("credited.jsonl");
    let r = run_with(&apply_args(&group, "3", &read, &manifest), &dsn);
    assert_eq!(r.code, 0, "{}", r.show());
    let (scope, scoped_key, ..) = node(&pool, asserted).await;
    assert_eq!(scope, Some(g));
    assert_eq!(
        scoped_key.as_deref(),
        Some(
            blake3::hash(b"epigraph:author-name:isolde_farthing")
                .as_bytes()
                .as_slice()
        ),
        "the key the group's next ingest of the name looks under"
    );
    for id in [with_public, with_theirs, organization, unexplained] {
        assert_eq!(node(&pool, id).await.0, None, "{id} stays public");
    }
    assert!(!reads(&pool, stranger, "agents", asserted).await);
    assert!(reads(&pool, member, "agents", asserted).await);
    assert!(reads(&pool, member, "edges", edge).await);
    let again = run_with(&["scope-authors", "--group", &group], &dsn);
    assert!(
        !again.stdout.contains(&asserted.to_string()),
        "a group's node is no candidate: {}",
        again.show()
    );

    let r = run_with(
        &[
            "reverse-scope-authors",
            "--manifest",
            p(&manifest),
            "--apply",
        ],
        &dsn,
    );
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(node(&pool, asserted).await, before);
    assert!(reads(&pool, stranger, "agents", asserted).await);
    drop_login(&pool, &role).await;
}
