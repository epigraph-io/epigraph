//! `backfill_factors --phase missing-factors --edges-from <list>` gives the
//! listed links the factor and the belief entry they miss, touches no other
//! link, and writes only with `--apply`.
//!
//! Every case runs the real binary.

#[path = "viewer_fixture.rs"]
mod fixture;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;

use sqlx::PgPool;
use uuid::Uuid;

/// Serve a default-modes `/health` forever; returns the base URL.
fn health() -> String {
    let body = serde_json::json!({
        "status": "healthy",
        "version": "0.0.0-fixture",
        "timestamp": "2026-01-01T00:00:00Z",
        "belief_modes": {
            "atom_fold": "legacy",
            "compound_belief": "legacy",
            "compound_write_guard": "warn",
            "contradict_compound_guard": "warn",
            "compound_source_edges": "frozen",
            "atom_cache_mode": "display",
            "inference": "off",
            "bp_apply": "off",
        },
    })
    .to_string();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the fixture");
    let addr = listener.local_addr().expect("fixture address");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut buf = [0u8; 4096];
            let mut head = Vec::new();
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => head.extend_from_slice(&buf[..n]),
                }
            }
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });
    format!("http://{addr}")
}

struct Run {
    code: Option<i32>,
    stdout: String,
    all: String,
}

impl Run {
    /// The report without the log lines, which carry the time.
    fn report(&self) -> &str {
        let at = self.stdout.find("link=").unwrap_or(0);
        &self.stdout[at..]
    }

    /// The report's line about `link`.
    fn line(&self, link: Uuid) -> &str {
        let start = format!("link={link} ");
        self.stdout
            .lines()
            .find_map(|l| l.strip_prefix(start.as_str()))
            .unwrap_or_else(|| panic!("no line for {link}: {}", self.all))
    }
}

async fn backfill(pool: &PgPool, args: &[&str]) -> Run {
    backfill_env(pool, args, &[]).await
}

/// [`backfill`] with more environment variables.
async fn backfill_env(pool: &PgPool, args: &[&str], env: &[(&str, &str)]) -> Run {
    let out = Command::new(env!("CARGO_BIN_EXE_backfill_factors"))
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("RUST_LOG", "warn")
        .env("DATABASE_URL", fixture::database_url_for(pool).await)
        .env("EPIGRAPH_API_URL", health())
        .envs(env.iter().copied())
        .current_dir(std::env::temp_dir())
        .args(args)
        .output()
        .expect("run backfill_factors");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let all = format!("{stdout}\n{}", String::from_utf8_lossy(&out.stderr));
    Run {
        code: out.status.code(),
        stdout,
        all,
    }
}

/// Run the phase over `links`; an `--apply` records to a file of its own.
async fn repair(pool: &PgPool, links: &[Uuid], extra: &[&str]) -> Run {
    if extra.contains(&"--apply") {
        let record = Record::new();
        return repair_to(pool, links, extra, &record).await;
    }
    let list = List::of(links);
    let mut args = vec![
        "--phase",
        "missing-factors",
        "--edges-from",
        list.0.to_str().unwrap(),
    ];
    args.extend(extra);
    backfill(pool, &args).await
}

/// [`repair`] with `--apply` and the undo record at `record`.
async fn repair_to(pool: &PgPool, links: &[Uuid], extra: &[&str], record: &Record) -> Run {
    let list = List::of(links);
    let mut args = vec![
        "--phase",
        "missing-factors",
        "--edges-from",
        list.0.to_str().unwrap(),
        "--undo-record",
        record.path(),
    ];
    args.extend(extra);
    backfill(pool, &args).await
}

/// Start an applying run and leave it running.
async fn start_apply(pool: &PgPool, list: &List, record: &Record) -> std::process::Child {
    Command::new(env!("CARGO_BIN_EXE_backfill_factors"))
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("DATABASE_URL", fixture::database_url_for(pool).await)
        .env("EPIGRAPH_API_URL", health())
        .current_dir(std::env::temp_dir())
        .args(["--phase", "missing-factors", "--apply", "--edges-from"])
        .arg(&list.0)
        .args(["--undo-record", record.path()])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("start backfill_factors")
}

/// Return once a session of this database waits for an advisory lock.
async fn wait_for_advisory_waiter(pool: &PgPool) {
    for _ in 0..600 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                             WHERE datname = current_database() AND wait_event = 'advisory')",
        )
        .fetch_one(pool)
        .await
        .expect("read the waits");
        if waiting {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("the repair never waited for the lock");
}

/// Take the run in `record` back.
async fn undo(pool: &PgPool, record: &Record, extra: &[&str]) -> Run {
    let mut args = vec![
        "--phase",
        "undo-missing-factors",
        "--undo-record",
        record.path(),
    ];
    args.extend(extra);
    backfill(pool, &args).await
}

/// A path for an undo record, removed on drop.
struct Record(PathBuf);

impl Record {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("missing-factors-{}.undo", Uuid::new_v4())))
    }

    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for Record {
    fn drop(&mut self) {
        std::fs::remove_file(&self.0).ok();
    }
}

/// A list file, removed on drop.
struct List(PathBuf);

impl List {
    fn of(links: &[Uuid]) -> Self {
        let path = std::env::temp_dir().join(format!("missing-factors-{}.txt", Uuid::new_v4()));
        let lines: Vec<String> = links.iter().map(Uuid::to_string).collect();
        std::fs::write(&path, format!("# links\n{}\n", lines.join("\n"))).expect("write list");
        Self(path)
    }
}

impl Drop for List {
    fn drop(&mut self) {
        std::fs::remove_file(&self.0).ok();
    }
}

/// A current claim with id `n` and, when given, a cached interval.
async fn claim(pool: &PgPool, agent: Uuid, n: u128, interval: Option<(f64, f64)>) -> Uuid {
    let (bel, pl) = interval.unzip();
    let id = Uuid::from_u128(n);
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, belief, \
                             plausibility) \
         VALUES ($1, 'paging ' || $1::text, sha256($1::text::bytea), 0.5, $2, $3, $4)",
    )
    .bind(id)
    .bind(agent)
    .bind(bel)
    .bind(pl)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

async fn supports(pool: &PgPool, source: Uuid, target: Uuid) -> Uuid {
    link(pool, source, target, "supports").await
}

/// A link stored as is: no dedup, no belief entry.
async fn link(pool: &PgPool, source: Uuid, target: Uuid, relationship: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', $3) RETURNING id",
    )
    .bind(source)
    .bind(target)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .expect("seed edge")
}

async fn exec(pool: &PgPool, sql: &str, id: Uuid) {
    sqlx::query(sql)
        .bind(id)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
}

/// Take away the factor the edge INSERT trigger minted for `link`.
async fn drop_factor(pool: &PgPool, link: Uuid) {
    let gone = sqlx::query("DELETE FROM factors WHERE properties->>'source_edge_id' = $1::text")
        .bind(link)
        .execute(pool)
        .await
        .expect("delete the factor")
        .rows_affected();
    assert_eq!(gone, 1, "PREMISE: the trigger minted one factor of {link}");
}

/// `(factors keyed to the link, entries in its edge slot)`.
async fn halves(pool: &PgPool, link: Uuid) -> (i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM factors WHERE properties->>'source_edge_id' = $1::text), \
                (SELECT count(*) FROM mass_functions WHERE slot_kind = 'edge' AND slot_id = $1)",
    )
    .bind(link)
    .fetch_one(pool)
    .await
    .expect("count the halves")
}

async fn belief(pool: &PgPool, claim: Uuid) -> Option<f64> {
    sqlx::query_scalar("SELECT belief FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read belief")
}

async fn agent(pool: &PgPool) -> Uuid {
    fixture::seed_agent_with_group(pool, "missing-factors")
        .await
        .0
}

/// The dry run (the default) prints what the apply then does, and stores
/// nothing; the apply repairs the listed links, beside an entry the target
/// already holds, and leaves an unlisted one alone; a second apply finds
/// nothing to do.
#[sqlx::test(migrations = "../../migrations")]
async fn listed_links_get_what_they_miss_and_only_with_apply(pool: PgPool) {
    let agent = agent(&pool).await;
    let believed = Some((0.8, 0.9));
    let mut from = Vec::new();
    for n in 1..=4 {
        from.push(claim(&pool, agent, n, believed).await);
    }
    let target = claim(&pool, agent, 10, None).await;
    let wired = supports(&pool, from[0], target).await;
    let first = repair(&pool, &[wired], &["--apply"]).await;
    assert_eq!(first.code, Some(0), "{}", first.all);
    assert_eq!(halves(&pool, wired).await, (1, 1), "{}", first.all);

    let no_entry = supports(&pool, from[1], target).await;
    let neither = supports(&pool, from[2], target).await;
    drop_factor(&pool, neither).await;
    let unlisted = supports(&pool, from[3], target).await;
    drop_factor(&pool, unlisted).await;
    let before = belief(&pool, target).await;
    let list = [wired, no_entry, neither];

    let dry = repair(&pool, &list, &[]).await;
    assert_eq!(dry.code, Some(0), "{}", dry.all);
    assert_eq!(
        dry.line(wired),
        "factor: present; belief entry: present",
        "{}",
        dry.all
    );
    assert_eq!(
        dry.line(no_entry),
        "factor: present; belief entry: would write supports entry",
        "{}",
        dry.all
    );
    assert!(
        dry.line(neither).starts_with("factor: would write ")
            && dry
                .line(neither)
                .ends_with("belief entry: would write supports entry"),
        "{}",
        dry.all
    );
    assert!(
        dry.stdout.contains("DRY RUN")
            && dry
                .stdout
                .contains("links=3 factors=1 belief_entries=2 beliefs_changed=1"),
        "{}",
        dry.all
    );
    assert!(!dry.all.contains(&unlisted.to_string()), "{}", dry.all);
    assert_eq!(
        halves(&pool, no_entry).await,
        (1, 0),
        "a dry run stores nothing"
    );
    assert_eq!(
        halves(&pool, neither).await,
        (0, 0),
        "a dry run stores nothing"
    );
    assert_eq!(
        belief(&pool, target).await,
        before,
        "a dry run stores nothing"
    );

    let run = repair(&pool, &list, &["--apply"]).await;
    assert_eq!(run.code, Some(0), "{}", run.all);
    assert_eq!(
        dry.report()
            .replace("would write", "wrote")
            .replace(" (DRY RUN, nothing written; --apply writes)", ""),
        run.report(),
        "the dry run printed what the apply did"
    );
    for link in list {
        assert_eq!(halves(&pool, link).await, (1, 1), "{link}: {}", run.all);
    }
    assert_ne!(belief(&pool, target).await, before, "refolded: {}", run.all);
    assert_eq!(halves(&pool, unlisted).await, (0, 0), "not on the list");

    let again = repair(&pool, &list, &["--apply"]).await;
    assert!(
        again.code == Some(0)
            && again
                .stdout
                .contains("links=3 factors=0 belief_entries=0 beliefs_changed=0"),
        "{}",
        again.all
    );
}

/// A link that must not hold the thing it lacks is reported with the reason
/// and left as it is.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_that_is_due_nothing_is_left_and_named(pool: PgPool) {
    let agent = agent(&pool).await;
    let source = claim(&pool, agent, 1, Some((0.8, 0.9))).await;
    let beliefless = claim(&pool, agent, 2, None).await;
    let mut to = Vec::new();
    for n in 10..16 {
        to.push(claim(&pool, agent, n, None).await);
    }
    let retired = supports(&pool, source, to[0]).await;
    drop_factor(&pool, retired).await;
    exec(
        &pool,
        "UPDATE edges SET valid_to = now() - interval '1 hour' WHERE id = $1",
        retired,
    )
    .await;
    let unmoving = supports(&pool, source, to[1]).await;
    exec(
        &pool,
        "UPDATE edges SET properties = '{\"moves_belief\": false}' WHERE id = $1",
        unmoving,
    )
    .await;
    let withdrawn = supports(&pool, source, to[2]).await;
    repair(&pool, &[withdrawn], &["--apply"]).await;
    exec(
        &pool,
        "UPDATE mass_functions SET retracted_at = now(), retracted_by = source_agent_id, \
                retract_reason = 'test' WHERE slot_id = $1",
        withdrawn,
    )
    .await;
    let from_beliefless = supports(&pool, beliefless, to[3]).await;
    let to_old = supports(&pool, source, to[4]).await;
    drop_factor(&pool, to_old).await;
    exec(
        &pool,
        "UPDATE claims SET is_current = false WHERE id = $1",
        to[4],
    )
    .await;
    let neutral = supports(&pool, source, to[5]).await;
    drop_factor(&pool, neutral).await;
    exec(
        &pool,
        "UPDATE edges SET relationship = 'refines' WHERE id = $1",
        neutral,
    )
    .await;
    let unknown = Uuid::from_u128(99);

    let list = [
        retired,
        unmoving,
        withdrawn,
        from_beliefless,
        to_old,
        neutral,
        unknown,
    ];
    let r = repair(&pool, &list, &["--apply"]).await;
    assert_eq!(r.code, Some(0), "{}", r.all);
    for (link, want) in [
        (retired, "skipped: not in force"),
        (
            unmoving,
            "factor: present; belief entry: none due (the link is marked as moving no belief)",
        ),
        (withdrawn, "factor: present; belief entry: present"),
        (
            from_beliefless,
            "factor: present; belief entry: none due (its source has no belief)",
        ),
        (to_old, "skipped: one of its claims is not current"),
        (
            neutral,
            "factor: none due (its relationship has none); \
             belief entry: none due (its relationship carries no belief)",
        ),
        (unknown, "skipped: no link between two claims has this id"),
    ] {
        assert_eq!(r.line(link), want, "{}", r.all);
    }
    assert!(
        r.stdout
            .contains("links=7 factors=0 belief_entries=0 beliefs_changed=0"),
        "{}",
        r.all
    );
}

/// One failure rolls the whole list back, names its link, and exits 1.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failure_writes_nothing_of_the_list(pool: PgPool) {
    let agent = agent(&pool).await;
    let source = claim(&pool, agent, 1, Some((0.8, 0.9))).await;
    let good_target = claim(&pool, agent, 10, None).await;
    let bad_target = claim(&pool, agent, 11, None).await;
    let good = supports(&pool, source, good_target).await;
    let bad = supports(&pool, source, bad_target).await;
    drop_factor(&pool, good).await;
    sqlx::raw_sql(&format!(
        "CREATE FUNCTION public.test_refuse() RETURNS trigger LANGUAGE plpgsql AS \
           $$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$; \
         CREATE TRIGGER test_refuse BEFORE INSERT ON mass_functions FOR EACH ROW \
           WHEN (NEW.claim_id = '{bad_target}') EXECUTE FUNCTION public.test_refuse();"
    ))
    .execute(&pool)
    .await
    .expect("install the refusal");

    let r = repair(&pool, &[good, bad], &["--apply"]).await;
    assert_eq!(r.code, Some(1), "{}", r.all);
    assert!(
        r.all.contains(&format!("link {bad}; nothing was written")),
        "{}",
        r.all
    );
    assert_eq!(halves(&pool, good).await, (0, 0), "rolled back: {}", r.all);
}

/// A flag that would do nothing is refused, before any database work.
#[sqlx::test(migrations = "../../migrations")]
async fn the_phase_refuses_flags_that_do_not_apply(pool: PgPool) {
    let list = List::of(&[]);
    let path = list.0.to_str().unwrap();
    for (args, names) in [
        (vec!["--phase", "missing-factors"], "--edges-from"),
        (vec!["--phase", "edges", "--apply"], "--apply"),
        (
            vec![
                "--phase",
                "missing-factors",
                "--edges-from",
                path,
                "--apply",
            ],
            "--undo-record",
        ),
        (
            vec![
                "--phase",
                "missing-factors",
                "--edges-from",
                path,
                "--undo-record",
                "x",
            ],
            "--undo-record",
        ),
        (
            vec!["--phase", "edges", "--undo-record", "x"],
            "--undo-record",
        ),
        (vec!["--phase", "undo-missing-factors"], "--undo-record"),
        (vec!["--apply"], "--apply"),
        (
            vec!["--phase", "edges", "--edges-from", path],
            "--edges-from",
        ),
        (
            vec![
                "--phase",
                "missing-factors",
                "--edges-from",
                path,
                "--limit",
                "1",
            ],
            "--limit",
        ),
        (
            vec![
                "--phase",
                "missing-factors",
                "--edges-from",
                path,
                "--offset",
                "1",
            ],
            "--offset",
        ),
        (
            vec![
                "--phase",
                "missing-factors",
                "--edges-from",
                path,
                "--apply",
                "--dry-run",
            ],
            "--dry-run",
        ),
    ] {
        let r = backfill(&pool, &args).await;
        assert!(
            r.code == Some(2) && r.all.contains(names),
            "{args:?}: {:?} {}",
            r.code,
            r.all
        );
    }
}

const REPEATS: &str = "none due (repeats link ";

/// A link that repeats one which holds the entry gets none, and the target's
/// belief stays what the first link made it. The repeat is recognised in the
/// other stored spelling, and the other way round where the relationship is
/// symmetric; a different relationship over the pair is a fact of its own.
#[sqlx::test(migrations = "../../migrations")]
async fn a_repeated_link_is_not_counted_twice(pool: PgPool) {
    let agent = agent(&pool).await;
    let believed = Some((0.8, 0.9));
    let source = claim(&pool, agent, 1, believed).await;
    let target = claim(&pool, agent, 10, None).await;
    let first = supports(&pool, source, target).await;
    let r = repair(&pool, &[first], &["--apply"]).await;
    assert_eq!(halves(&pool, first).await, (1, 1), "{}", r.all);
    let once = belief(&pool, target).await.expect("folded");
    assert!((once - 0.448).abs() < 0.0005, "PREMISE: {once}");

    let same = supports(&pool, source, target).await;
    let upper = link(&pool, source, target, "SUPPORTS").await;
    let r = repair(&pool, &[same, upper], &["--apply"]).await;
    assert_eq!(r.code, Some(0), "{}", r.all);
    for repeat in [same, upper] {
        assert!(
            r.line(repeat)
                .ends_with(&format!("belief entry: {REPEATS}{first}, which has one)")),
            "{}",
            r.all
        );
        assert_eq!(halves(&pool, repeat).await.1, 0, "{}", r.all);
    }
    assert!(
        r.stdout
            .contains("belief_entries=0 beliefs_changed=0 repeats=2 sealed=0"),
        "{}",
        r.all
    );
    assert_eq!(belief(&pool, target).await, Some(once), "{}", r.all);

    let other = link(&pool, source, target, "corroborates").await;
    let r = repair(&pool, &[other], &["--apply"]).await;
    assert_eq!(halves(&pool, other).await.1, 1, "{}", r.all);

    // Symmetric, the other way round: both ends hold a belief.
    let a = claim(&pool, agent, 3, believed).await;
    let b = claim(&pool, agent, 4, believed).await;
    let forth = link(&pool, a, b, "contradicts").await;
    let back = link(&pool, b, a, "contradicts").await;
    let r = repair(&pool, &[forth], &["--apply"]).await;
    assert_eq!(halves(&pool, forth).await.1, 1, "{}", r.all);
    let r = repair(&pool, &[back], &["--apply"]).await;
    assert!(r.line(back).contains(REPEATS), "{}", r.all);
    assert_eq!(halves(&pool, back).await.1, 0, "{}", r.all);
    // A directional one the other way round is another fact.
    let forth = supports(&pool, a, b).await;
    let back = supports(&pool, b, a).await;
    let r = repair(&pool, &[forth, back], &["--apply"]).await;
    assert_eq!(halves(&pool, forth).await.1, 1, "{}", r.all);
    assert_eq!(halves(&pool, back).await.1, 1, "{}", r.all);
}

/// Two listed repeats that both lack the entry get one between them, and a
/// repeat whose twin was retracted states the fact alone, so it gets its own.
#[sqlx::test(migrations = "../../migrations")]
async fn repeats_that_all_lack_the_entry_get_one(pool: PgPool) {
    let agent = agent(&pool).await;
    let source = claim(&pool, agent, 1, Some((0.8, 0.9))).await;
    let target = claim(&pool, agent, 10, None).await;
    let first = supports(&pool, source, target).await;
    let second = supports(&pool, source, target).await;
    let r = repair(&pool, &[second, first], &["--apply"]).await;
    assert_eq!(r.code, Some(0), "{}", r.all);
    assert!(r.stdout.contains("belief_entries=1 "), "{}", r.all);
    assert!(r.line(second).contains(REPEATS), "{}", r.all);
    assert_eq!(halves(&pool, first).await.1, 1, "{}", r.all);
    assert_eq!(halves(&pool, second).await.1, 0, "{}", r.all);

    exec(
        &pool,
        "UPDATE edges SET valid_to = now() - interval '1 hour' WHERE id = $1",
        first,
    )
    .await;
    let r = repair(&pool, &[second], &["--apply"]).await;
    assert_eq!(halves(&pool, second).await.1, 1, "{}", r.all);
}

/// Repairs that run at once, each over another copy of one fact, store one
/// entry between them. The copies of the symmetric fact have different targets,
/// so the targets' own locks do not order them.
#[sqlx::test(migrations = "../../migrations")]
async fn repairs_at_once_store_one_entry_per_fact(pool: PgPool) {
    let agent = agent(&pool).await;
    let believed = Some((0.8, 0.9));
    for round in 0..4_u128 {
        let a = claim(&pool, agent, 100 + 2 * round, believed).await;
        let b = claim(&pool, agent, 101 + 2 * round, believed).await;
        for (one, two) in [
            (supports(&pool, a, b).await, supports(&pool, a, b).await),
            (
                link(&pool, a, b, "contradicts").await,
                link(&pool, b, a, "contradicts").await,
            ),
        ] {
            let list = [List::of(&[one]), List::of(&[two])];
            // Processes, started together: `backfill` blocks until its run ends.
            let url = fixture::database_url_for(&pool).await;
            let api = health();
            let records = [Record::new(), Record::new()];
            let runs: Vec<_> = list
                .iter()
                .zip(&records)
                .map(|(l, record)| {
                    Command::new(env!("CARGO_BIN_EXE_backfill_factors"))
                        .env_clear()
                        .env("PATH", std::env::var("PATH").unwrap_or_default())
                        .env("DATABASE_URL", &url)
                        .env("EPIGRAPH_API_URL", &api)
                        .current_dir(std::env::temp_dir())
                        .args(["--phase", "missing-factors", "--apply", "--edges-from"])
                        .arg(&l.0)
                        .args(["--undo-record", record.path()])
                        .stdout(std::process::Stdio::piped())
                        .stderr(std::process::Stdio::piped())
                        .spawn()
                        .expect("start backfill_factors")
                })
                .collect();
            for run in runs {
                let out = run.wait_with_output().expect("backfill_factors ends");
                assert!(
                    out.status.success(),
                    "{}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
            assert_eq!(
                halves(&pool, one).await.1 + halves(&pool, two).await.1,
                1,
                "round {round}: {one} and {two} state one fact"
            );
        }
    }
}

/// A seal takes neither half of a link away, so a link with a sealed end, and
/// a sealed link, get what a normal write gives them; the report counts them.
#[sqlx::test(migrations = "../../migrations")]
async fn sealed_links_are_repaired_and_counted(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "sealed").await;
    let mut c = Vec::new();
    for n in 0..8 {
        c.push(fixture::seed_group_claim(&pool, agent, group, &format!("sealed {n}")).await);
    }
    for source in [c[0], c[2], c[4], c[6]] {
        exec(
            &pool,
            "UPDATE claims SET belief = 0.8, plausibility = 0.9 WHERE id = $1",
            source,
        )
        .await;
    }
    let from_sealed = supports(&pool, c[0], c[1]).await;
    let to_sealed = supports(&pool, c[2], c[3]).await;
    let sealed_link = supports(&pool, c[4], c[5]).await;
    let wired = supports(&pool, c[6], c[7]).await;
    drop_factor(&pool, from_sealed).await;
    let r = repair(&pool, &[wired], &["--apply"]).await;
    assert_eq!(halves(&pool, wired).await, (1, 1), "{}", r.all);
    let kept = belief(&pool, c[7]).await;

    let mut conn = pool.acquire().await.expect("acquire");
    for claim in [c[0], c[3], c[6], c[7]] {
        fixture::seal_bare_claim(&mut conn, group, claim).await;
    }
    drop(conn);
    sqlx::query(
        "INSERT INTO edge_encryption (edge_id, group_id, epoch, privacy_tier) \
         VALUES ($1, $2, 0, 'fully_private')",
    )
    .bind(sealed_link)
    .bind(group)
    .execute(&pool)
    .await
    .expect("seal the link");
    assert_eq!(
        halves(&pool, wired).await,
        (1, 1),
        "a seal of both ends leaves the factor and the entry"
    );
    assert_eq!(belief(&pool, c[7]).await, kept, "and the stored belief");

    let links = [from_sealed, to_sealed, sealed_link];
    let dry = repair(&pool, &links, &[]).await;
    assert_eq!(dry.code, Some(0), "{}", dry.all);
    assert!(
        dry.stdout.contains("belief_entries=3 ") && dry.stdout.contains(" sealed=3"),
        "{}",
        dry.all
    );
    let r = repair(&pool, &links, &["--apply"]).await;
    for link in links {
        assert!(r.line(link).ends_with("; sealed"), "{}", r.all);
        assert_eq!(halves(&pool, link).await, (1, 1), "{}", r.all);
    }
}

/// With a calibration file that does not load the entries would be weighted by
/// built-in numbers: an apply refuses, and a dry run still answers.
#[sqlx::test(migrations = "../../migrations")]
async fn an_apply_refuses_a_calibration_that_does_not_load(pool: PgPool) {
    let agent = agent(&pool).await;
    let source = claim(&pool, agent, 1, Some((0.8, 0.9))).await;
    let target = claim(&pool, agent, 10, None).await;
    let link = supports(&pool, source, target).await;
    let list = List::of(&[link]);
    let record = Record::new();
    let args = [
        "--phase",
        "missing-factors",
        "--edges-from",
        list.0.to_str().unwrap(),
        "--apply",
        "--undo-record",
        record.path(),
    ];
    let env = [("CALIBRATION_PATH", "/nonexistent/calibration.toml")];
    let r = backfill_env(&pool, &args, &env).await;
    assert_eq!(r.code, Some(2), "{}", r.all);
    assert!(
        r.all.contains("refusing --phase missing-factors --apply"),
        "{}",
        r.all
    );
    assert_eq!(halves(&pool, link).await.1, 0, "{}", r.all);
    let dry = backfill_env(&pool, &args[..4], &env).await;
    assert_eq!(dry.code, Some(0), "{}", dry.all);
}

/// A row as a candidate, past the guard that refuses the way back.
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

/// Neither half is written for a link that is a candidate or touches one: the
/// link itself, its source, its target.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_with_a_candidate_part_is_left(pool: PgPool) {
    let agent = agent(&pool).await;
    let mut links = Vec::new();
    for (n, part) in ["link", "source", "target"].into_iter().enumerate() {
        let n = n as u128;
        let source = claim(&pool, agent, 1 + n, Some((0.8, 0.9))).await;
        let target = claim(&pool, agent, 10 + n, None).await;
        let link = supports(&pool, source, target).await;
        drop_factor(&pool, link).await;
        match part {
            "link" => as_candidate(&pool, "edges", link).await,
            "source" => as_candidate(&pool, "claims", source).await,
            _ => as_candidate(&pool, "claims", target).await,
        }
        links.push((part, link));
    }
    let list: Vec<Uuid> = links.iter().map(|(_, link)| *link).collect();
    let r = repair(&pool, &list, &["--apply"]).await;
    assert_eq!(r.code, Some(0), "{}", r.all);
    for (part, link) in links {
        assert_eq!(
            r.line(link),
            "skipped: the link or one of its claims is not committed",
            "{part}: {}",
            r.all
        );
        assert_eq!(halves(&pool, link).await, (0, 0), "{part}: {}", r.all);
    }
}

/// A factor of the link's type and pair counts in any frame: one that was
/// filed in a named frame is not joined by a second one without a frame.
#[sqlx::test(migrations = "../../migrations")]
async fn a_factor_in_a_named_frame_counts(pool: PgPool) {
    let agent = agent(&pool).await;
    let source = claim(&pool, agent, 1, Some((0.8, 0.9))).await;
    let target = claim(&pool, agent, 10, None).await;
    let link = supports(&pool, source, target).await;
    let frame = fixture::seed_frame(&pool, "a named frame").await;
    let moved = sqlx::query(
        "UPDATE factors SET frame_id = $2 WHERE properties->>'source_edge_id' = $1::text",
    )
    .bind(link)
    .bind(frame)
    .execute(&pool)
    .await
    .expect("file the factor in the frame")
    .rows_affected();
    assert_eq!(moved, 1, "PREMISE: the trigger minted one factor");
    let r = repair(&pool, &[link], &["--apply"]).await;
    assert!(r.line(link).starts_with("factor: present; "), "{}", r.all);
    let factors: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM factors WHERE variable_ids @> ARRAY[$1, $2]::uuid[]",
    )
    .bind(source)
    .bind(target)
    .fetch_one(&pool)
    .await
    .expect("count factors");
    assert_eq!(factors, 1, "{}", r.all);
}

/// A repair locks the pairs of its symmetric links before any target: while it
/// waits for one, another writer can lock every target of the list.
#[sqlx::test(migrations = "../../migrations")]
async fn a_repair_waits_for_a_symmetric_pair_before_it_holds_a_target(pool: PgPool) {
    let agent = agent(&pool).await;
    let believed = Some((0.8, 0.9));
    let a = claim(&pool, agent, 1, believed).await;
    let b = claim(&pool, agent, 2, believed).await;
    let target = claim(&pool, agent, 3, None).await;
    let list = [
        supports(&pool, a, target).await,
        link(&pool, a, b, "contradicts").await,
        link(&pool, b, a, "contradicts").await,
    ];
    let mut held = pool.begin().await.expect("begin");
    epigraph_db::EdgeRepository::lock_symmetric_pairs_conn(&mut held, &[(b, a, "contradicts")])
        .await
        .expect("hold the pair");
    let file = List::of(&list);
    let record = Record::new();
    let run = start_apply(&pool, &file, &record).await;
    wait_for_advisory_waiter(&pool).await;
    sqlx::query("SELECT 1 FROM claims WHERE id = ANY($1) FOR UPDATE NOWAIT")
        .bind([a, b, target])
        .execute(&mut *held)
        .await
        .expect("the waiting repair holds no claim");
    held.commit().await.expect("release");
    let out = run.wait_with_output().expect("backfill_factors ends");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut stored = Vec::new();
    for link in list {
        stored.push(halves(&pool, link).await.1);
    }
    assert_eq!(stored.iter().sum::<i64>(), 2, "{stored:?}");
}

/// Every row of the tables a repair writes, as PostgreSQL prints it, without
/// the time of the last fold, which a reversal stamps again.
async fn state(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT 'factor ' || to_jsonb(f)::text FROM factors f \
         UNION ALL SELECT 'entry ' || to_jsonb(m)::text FROM mass_functions m \
         UNION ALL SELECT 'frame ' || to_jsonb(cf)::text FROM claim_frames cf \
         UNION ALL SELECT 'claim ' || (to_jsonb(c) - 'belief_folded_at' - 'updated_at')::text \
                     FROM claims c \
         ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("read the state")
}

/// Two targets: one new to belief, one with an entry and a cached belief from
/// an earlier repair. Returns the links to repair and the second target.
async fn two_targets(pool: &PgPool) -> (Vec<Uuid>, Uuid) {
    let agent = agent(pool).await;
    let mut from = Vec::new();
    // An interval whose decimals have no short binary form.
    for n in 1..=4 {
        from.push(claim(pool, agent, n, Some((0.1 + 0.2 * n as f64, 0.95))).await);
    }
    let fresh = claim(pool, agent, 10, None).await;
    let held = claim(pool, agent, 11, None).await;
    let wired = supports(pool, from[0], held).await;
    let first = repair(pool, &[wired], &["--apply"]).await;
    assert_eq!(first.code, Some(0), "{}", first.all);
    let links = vec![
        supports(pool, from[1], held).await,
        supports(pool, from[2], fresh).await,
        supports(pool, from[3], fresh).await,
    ];
    drop_factor(pool, links[0]).await;
    drop_factor(pool, links[1]).await;
    (links, held)
}

/// The reversal puts every row back exactly, and only with `--apply`.
#[sqlx::test(migrations = "../../migrations")]
async fn an_apply_is_undone_from_its_record(pool: PgPool) {
    use std::os::unix::fs::PermissionsExt;
    let (links, held) = two_targets(&pool).await;
    // The repair sets the index of an assignment that has another one.
    exec(
        &pool,
        "UPDATE claim_frames SET hypothesis_index = NULL WHERE claim_id = $1",
        held,
    )
    .await;
    let before = state(&pool).await;
    let record = Record::new();
    let run = repair_to(&pool, &links, &["--apply"], &record).await;
    assert_eq!(run.code, Some(0), "{}", run.all);
    assert!(
        run.stdout
            .contains("factors=2 belief_entries=3 beliefs_changed=2"),
        "{}",
        run.all
    );
    let mode = std::fs::metadata(&record.0).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "the record names claims");
    let after = state(&pool).await;
    assert_ne!(after, before);

    let dry = undo(&pool, &record, &[]).await;
    assert_eq!(dry.code, Some(0), "{}", dry.all);
    let counts = "factors_removed=2 belief_entries_removed=3 frame_assignments_restored=2 \
                  beliefs_restored=2 messages_removed=0";
    assert!(
        dry.stdout.contains("DRY RUN") && dry.stdout.contains(counts),
        "{}",
        dry.all
    );
    assert_eq!(state(&pool).await, after, "a dry run undoes nothing");

    let undone = undo(&pool, &record, &["--apply"]).await;
    assert!(
        undone.code == Some(0) && undone.stdout.contains(counts),
        "{}",
        undone.all
    );
    assert_eq!(state(&pool).await, before, "{}", undone.all);

    let again = undo(&pool, &record, &["--apply"]).await;
    assert!(
        again.code == Some(0) && again.stdout.contains("nothing to undo"),
        "{}",
        again.all
    );
    assert_eq!(state(&pool).await, before);
    // The record of an earlier run is never written over.
    let text = std::fs::read(&record.0).unwrap();
    let rerun = repair_to(&pool, &links, &["--apply"], &record).await;
    assert!(
        rerun.code == Some(1) && rerun.all.contains("exists"),
        "{}",
        rerun.all
    );
    assert_eq!(std::fs::read(&record.0).unwrap(), text);
    assert_eq!(state(&pool).await, before);
}

/// A write after the run stops the whole reversal, whichever row it hit.
#[sqlx::test(migrations = "../../migrations")]
async fn an_undo_refuses_when_a_recorded_row_was_written_since(pool: PgPool) {
    let (links, held) = two_targets(&pool).await;
    let record = Record::new();
    let run = repair_to(&pool, &links, &["--apply"], &record).await;
    assert_eq!(run.code, Some(0), "{}", run.all);
    for (change, back, id, names) in [
        (
            "UPDATE claims SET belief = belief / 2 WHERE id = $1",
            "UPDATE claims SET belief = belief * 2 WHERE id = $1",
            held,
            "belief of claim",
        ),
        (
            "UPDATE mass_functions SET source_strength = source_strength / 2 \
              WHERE slot_kind = 'edge' AND slot_id = $1",
            "UPDATE mass_functions SET source_strength = source_strength * 2 \
              WHERE slot_kind = 'edge' AND slot_id = $1",
            links[1],
            "MassFunctions",
        ),
        (
            "UPDATE factors SET description = 'later' \
              WHERE properties->>'source_edge_id' = $1::text",
            "UPDATE factors SET description = NULL \
              WHERE properties->>'source_edge_id' = $1::text",
            links[0],
            "Factors",
        ),
    ] {
        exec(&pool, change, id).await;
        let changed = state(&pool).await;
        let refused = undo(&pool, &record, &["--apply"]).await;
        assert!(
            refused.code == Some(1)
                && refused.all.contains("nothing was undone")
                && refused.all.contains(names),
            "{names}: {}",
            refused.all
        );
        assert_eq!(state(&pool).await, changed, "{names}");
        exec(&pool, back, id).await;
    }
    // One recorded row removed by hand: neither done nor undone.
    exec(
        &pool,
        "DELETE FROM factors WHERE properties->>'source_edge_id' = $1::text",
        links[0],
    )
    .await;
    let part = state(&pool).await;
    let refused = undo(&pool, &record, &["--apply"]).await;
    assert!(
        refused.code == Some(1) && refused.all.contains("1 are already as before it"),
        "{}",
        refused.all
    );
    assert_eq!(state(&pool).await, part);
}

/// The record is written before the commit. When the commit then fails, the
/// graph is as before and the record undoes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_record_whose_run_never_committed_undoes_nothing(pool: PgPool) {
    let (links, _) = two_targets(&pool).await;
    let before = state(&pool).await;
    for sql in [
        "CREATE FUNCTION refuse_commit() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN RAISE EXCEPTION 'refused at commit'; END $$",
        "CREATE CONSTRAINT TRIGGER refuse_commit AFTER INSERT ON mass_functions \
         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION refuse_commit()",
    ] {
        sqlx::query(sql).execute(&pool).await.expect(sql);
    }
    let record = Record::new();
    let run = repair_to(&pool, &links, &["--apply"], &record).await;
    assert!(
        run.code == Some(1) && run.all.contains("undo-missing-factors"),
        "{}",
        run.all
    );
    assert_eq!(state(&pool).await, before);
    let undone = undo(&pool, &record, &["--apply"]).await;
    assert!(
        undone.code == Some(0) && undone.stdout.contains("nothing to undo"),
        "{}",
        undone.all
    );
    assert_eq!(state(&pool).await, before);

    // A record cut short is refused.
    let text = std::fs::read_to_string(&record.0).unwrap();
    std::fs::write(&record.0, &text[..text.len() / 2]).unwrap();
    let cut = undo(&pool, &record, &["--apply"]).await;
    assert!(
        cut.code == Some(1) && cut.all.contains("no complete undo record"),
        "{}",
        cut.all
    );
}

/// A record that cannot be written stops the run before it commits.
#[sqlx::test(migrations = "../../migrations")]
async fn an_apply_without_its_record_writes_nothing(pool: PgPool) {
    let (links, _) = two_targets(&pool).await;
    let before = state(&pool).await;
    let nowhere = Record(std::env::temp_dir().join(format!("{}/undo", Uuid::new_v4())));
    let run = repair_to(&pool, &links, &["--apply"], &nowhere).await;
    assert!(
        run.code == Some(1) && run.all.contains("undo record"),
        "{}",
        run.all
    );
    assert_eq!(state(&pool).await, before);
}

/// [`two_targets`], the held one with a stored belief that leaves open-world
/// mass, which the repair's refold takes away.
async fn two_targets_one_open_world(pool: &PgPool) -> (Vec<Uuid>, Uuid) {
    let (links, held) = two_targets(pool).await;
    exec(
        pool,
        "UPDATE mass_functions SET masses = '{\"0\": 0.5, \"0,1\": 0.2, \"~\": 0.3}' \
          WHERE claim_id = $1",
        held,
    )
    .await;
    let (_scoped, viewer) = fixture::bypass(pool).await;
    let mut tx = pool.begin().await.expect("begin");
    epigraph_engine::edge_factor::recompute_claim_belief_binary(&mut tx, &viewer, held)
        .await
        .expect("fold");
    tx.commit().await.expect("commit");
    (links, held)
}

async fn open_world(pool: &PgPool, claim: Uuid) -> f64 {
    sqlx::query_scalar("SELECT open_world_mass FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read open_world_mass")
}

/// The stored open-world mass of a target comes back with its belief, and a
/// later write to it alone stops the reversal like any other.
#[sqlx::test(migrations = "../../migrations")]
async fn an_undo_puts_the_open_world_mass_back(pool: PgPool) {
    let (links, held) = two_targets_one_open_world(&pool).await;
    let before = state(&pool).await;
    let was = open_world(&pool, held).await;
    let record = Record::new();
    let run = repair_to(&pool, &links, &["--apply"], &record).await;
    assert_eq!(run.code, Some(0), "{}", run.all);
    let left = open_world(&pool, held).await;
    assert!(
        was > 0.0 && left != was,
        "PREMISE: the run moved it, {was} to {left}"
    );

    exec(
        &pool,
        "UPDATE claims SET open_world_mass = 0.125 WHERE id = $1",
        held,
    )
    .await;
    let changed = state(&pool).await;
    let refused = undo(&pool, &record, &["--apply"]).await;
    assert!(
        refused.code == Some(1) && refused.all.contains(&format!("belief of claim {held}")),
        "{}",
        refused.all
    );
    assert_eq!(state(&pool).await, changed);
    sqlx::query("UPDATE claims SET open_world_mass = $2 WHERE id = $1")
        .bind(held)
        .bind(left)
        .execute(&pool)
        .await
        .expect("the run's value again");

    let undone = undo(&pool, &record, &["--apply"]).await;
    assert!(
        undone.code == Some(0) && undone.stdout.contains("beliefs_restored=2"),
        "{}",
        undone.all
    );
    assert_eq!(open_world(&pool, held).await.to_bits(), was.to_bits());
    assert_eq!(state(&pool).await, before);
}

/// What another writer adds during the run, on a pair and a target of the
/// list, is not in the record, and the reversal leaves it.
#[sqlx::test(migrations = "../../migrations")]
async fn an_undo_leaves_what_another_writer_added_during_the_run(pool: PgPool) {
    let (links, held) = two_targets(&pool).await;
    // The run stops at its first factor until the other writer commits.
    for sql in [
        "CREATE FUNCTION wait_at_factor() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN PERFORM pg_advisory_xact_lock(4711); RETURN NEW; END $$",
        "CREATE TRIGGER wait_at_factor BEFORE INSERT ON factors \
         FOR EACH ROW EXECUTE FUNCTION wait_at_factor()",
    ] {
        sqlx::query(sql).execute(&pool).await.expect(sql);
    }
    let before = state(&pool).await;
    let mut other = pool.begin().await.expect("begin");
    sqlx::query("SELECT pg_advisory_xact_lock(4711)")
        .execute(&mut *other)
        .await
        .expect("hold the factors");
    let file = List::of(&links);
    let record = Record::new();
    let run = start_apply(&pool, &file, &record).await;
    wait_for_advisory_waiter(&pool).await;
    // A second link on the pair of `links[0]`: the trigger mints its factor.
    let theirs: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         SELECT source_id, source_type, target_id, target_type, 'contradicts' \
           FROM edges WHERE id = $1 RETURNING id",
    )
    .bind(links[0])
    .fetch_one(&mut *other)
    .await
    .expect("their link");
    let stored = sqlx::query(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses, slot_kind, \
                                     slot_id, locality_tag) \
         SELECT claim_id, frame_id, source_agent_id, '{\"1\": 0.4, \"0,1\": 0.6}', 'edge', \
                $2, locality_tag \
           FROM mass_functions WHERE claim_id = $1",
    )
    .bind(held)
    .bind(theirs)
    .execute(&mut *other)
    .await
    .expect("their entry")
    .rows_affected();
    assert_eq!(stored, 1, "PREMISE");
    other.commit().await.expect("commit");
    let out = run.wait_with_output().expect("backfill_factors ends");
    let said = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success() && said.contains("factors=2 belief_entries=3"),
        "{said}"
    );
    assert_eq!(halves(&pool, theirs).await, (1, 1), "PREMISE");

    let undone = undo(&pool, &record, &["--apply"]).await;
    let counts = "factors_removed=2 belief_entries_removed=3";
    assert!(
        undone.code == Some(0) && undone.stdout.contains(counts),
        "{}",
        undone.all
    );
    assert_eq!(halves(&pool, theirs).await, (1, 1), "theirs stays");
    let mut rest = state(&pool).await;
    rest.retain(|row| !row.contains(&theirs.to_string()));
    assert_eq!(rest, before);
}

/// A run whose own factor the record cannot find again does not commit.
#[sqlx::test(migrations = "../../migrations")]
async fn a_run_its_record_would_not_cover_writes_nothing(pool: PgPool) {
    let (links, _) = two_targets(&pool).await;
    for sql in [
        "CREATE FUNCTION lose_the_link() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN NEW.properties := NEW.properties - 'source_edge_id'; RETURN NEW; END $$",
        "CREATE TRIGGER lose_the_link BEFORE INSERT ON factors \
         FOR EACH ROW EXECUTE FUNCTION lose_the_link()",
    ] {
        sqlx::query(sql).execute(&pool).await.expect(sql);
    }
    let before = state(&pool).await;
    let record = Record::new();
    let run = repair_to(&pool, &links, &["--apply"], &record).await;
    assert!(
        run.code == Some(1) && run.all.contains("but the undo record found 0"),
        "{}",
        run.all
    );
    assert_eq!(state(&pool).await, before);
    assert!(!record.0.exists(), "no record of a run that wrote nothing");
}
