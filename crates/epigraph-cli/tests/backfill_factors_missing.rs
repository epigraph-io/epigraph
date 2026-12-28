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
    let out = Command::new(env!("CARGO_BIN_EXE_backfill_factors"))
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("RUST_LOG", "warn")
        .env("DATABASE_URL", fixture::database_url_for(pool).await)
        .env("EPIGRAPH_API_URL", health())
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

/// Run the phase over `links`.
async fn repair(pool: &PgPool, links: &[Uuid], extra: &[&str]) -> Run {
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
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'supports') RETURNING id",
    )
    .bind(source)
    .bind(target)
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
