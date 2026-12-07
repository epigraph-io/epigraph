//! The database's authority surface is pinned by a committed snapshot
//! (backlog 055c6c0c).
//!
//! # What is pinned
//!
//! `scripts/authority_snapshot.sql` prints, one sorted text line per item and
//! with no OIDs, database name or timestamps:
//!
//! * every function in `public`, SECURITY INVOKER as well as DEFINER (the RLS
//!   policy helpers such as `epigraph_bypass()` and the trigger functions are
//!   invokers, and re-bodying one changes what a policy or a guard allows):
//!   signature, owner, security, language, LEAKPROOF, md5 of the body, pinned
//!   settings (`proconfig`), and whether PUBLIC may EXECUTE it;
//! * every view's owner, options (`security_invoker`, `security_barrier`,
//!   `check_option`) and an md5 of its deparsed definition;
//! * every table's owner and ROW LEVEL SECURITY / FORCE ROW LEVEL SECURITY;
//! * every RLS policy (`pg_policies`: table, name, permissive, command, roles,
//!   USING, WITH CHECK);
//! * database, schema, table, sequence, view, column and function grants held
//!   by ANY grantee except the login that ran the migrations, plus default
//!   privileges;
//! * the SUPERUSER, BYPASSRLS, CREATEROLE, CREATEDB, REPLICATION and INHERIT
//!   attributes, the `ALTER ROLE ... SET` settings that apply to this database,
//!   and the memberships of every reported role: the seven roles the migrations
//!   create (`epigraph_app`, `epigraph_maintenance`, `epigraph_seed`,
//!   `epigraph_identity_attestor`, `epigraph_bba_guard_owner`,
//!   `epigraph_operator_link_retirer`, `epigraph_frame_purger`; an absent one
//!   prints as `missing`) and
//!   any other role that holds a privilege, owns an object, is named by a
//!   policy or appears in a default-privilege entry in this database, so a
//!   migration that creates a new role and grants to it shows both;
//! * `ALTER DATABASE ... SET` settings of this database;
//! * the user triggers on `claims`, `edges`, `papers` and `mass_functions`.
//!
//! The committed result is `docs/tenancy/authority-snapshot.txt`.
//! [`the_committed_snapshot_matches_a_fresh_migrated_database`] runs the same
//! SQL (`include_str!`) on a database migrated from empty and fails on any
//! difference, printing a unified-style line diff and the regeneration
//! command. A pull request that changes any of the above therefore changes
//! the file too, and a reviewer reads the authority change as a diff.
//!
//! # Regenerating
//!
//! ```text
//! DATABASE_URL=<a fresh database migrated from empty> scripts/authority_snapshot.sh
//! ```
//!
//! `scripts/authority_snapshot.sh` runs the SQL with psql (search_path pinned
//! to `public`, as here) and rewrites the file. Run it in the same pull request
//! as every migration that changes the authority surface; a branch that merges
//! after another migration lands regenerates at merge.
//!
//! # Choices that keep two fresh databases byte-identical
//!
//! * There is no migration-created "migrate" role: the login that runs the
//!   migrations is provisioned by the deployment and owns most objects, so an
//!   owner or grantee equal to the database owner prints as `<migrator>`, and
//!   that login's own grants, attributes and memberships are not reported.
//!   The file is the same for any login that both owns and migrated the
//!   database (as `cargo test`'s and CI's databases are).
//! * LOGIN is not reported. It is deployment state, and `app_role_nologin.rs`
//!   flips `epigraph_app`'s LOGIN on the shared test cluster while this test
//!   may be running.
//! * Roles are cluster-wide but privileges, ownership and policies are per
//!   database, so the reported set is drawn from this database only: a role
//!   another test creates on the shared cluster (often a member of a migration
//!   role) holds nothing here and is not reported. Only the memberships a
//!   reported role holds are printed, never the members other tests add.
//! * Function EXECUTE for PUBLIC is the default on every function, so it is
//!   reported for definers only, on the definer's own line.
//! * Every ordering is `COLLATE "C"`; deparsed newlines print as `\n`.
//! * Deparsed expression text can differ across PostgreSQL major versions:
//!   the file is generated on the major CI's postgres service runs, and an
//!   upgrade of that major regenerates it.
//!
//! # Role
//!
//! The snapshot runs as `epigraph_app` (`SET LOCAL ROLE`), the repository's
//! least-privilege convention: every catalog it reads is readable by that
//! role, so no admin read is needed. The mutation test changes the schema on
//! the harness's admin connection and reads the snapshot back as
//! `epigraph_app` inside the same rolled-back transaction.
//!
//! # Load-bearing
//!
//! [`every_authority_change_fails_the_snapshot_with_a_readable_diff`] applies
//! one change per covered section (a new policy, an altered policy, a grant to
//! the application role, a flipped FORCE ROW LEVEL SECURITY, a new definer, a
//! re-bodied invoker policy helper, a no-op'd trigger function, a new role
//! with a grant, a view's `security_invoker` reset, a role setting, a database
//! grant, a disabled trigger, a role attribute) on a fresh database, each in
//! its own rolled-back transaction, and asserts the diff against that
//! database's own unchanged snapshot is non-empty, names the changed row with
//! `-`/`+`, and that the failure report carries the regeneration command. It
//! reports every probe that fails, not only the first. No scratch migration is
//! committed.

use sqlx::{PgPool, Postgres, Transaction};

/// The snapshot query, shared with `scripts/authority_snapshot.sh`.
const SNAPSHOT_SQL: &str = include_str!("../../../scripts/authority_snapshot.sql");

/// The committed snapshot, relative to the repository root.
const COMMITTED_PATH: &str = "docs/tenancy/authority-snapshot.txt";

/// The regeneration command a failure prints.
const REGENERATE: &str =
    "DATABASE_URL=<a fresh database migrated from empty> scripts/authority_snapshot.sh";

/// Lines of the diff a failure prints at most.
const MAX_DIFF_LINES: usize = 400;

fn committed_file() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(COMMITTED_PATH)
}

/// Run the snapshot SQL inside `tx` as `epigraph_app`, with the search_path
/// the .sh pins, and render it exactly as `psql --tuples-only --no-align`
/// writes it (one line per row, each newline-terminated). The role and path
/// are `SET LOCAL`, so they end with the transaction.
async fn snapshot_in(tx: &mut Transaction<'_, Postgres>) -> String {
    sqlx::query("SET LOCAL search_path = public")
        .execute(&mut **tx)
        .await
        .expect("pin search_path");
    sqlx::query("SET LOCAL ROLE epigraph_app")
        .execute(&mut **tx)
        .await
        .expect("SET LOCAL ROLE epigraph_app");
    let rows: Vec<String> = sqlx::query_scalar(SNAPSHOT_SQL)
        .fetch_all(&mut **tx)
        .await
        .expect("run scripts/authority_snapshot.sql");
    sqlx::query("RESET ROLE")
        .execute(&mut **tx)
        .await
        .expect("RESET ROLE");
    let mut out = String::new();
    for row in rows {
        assert!(
            !row.contains('\n'),
            "a snapshot row spans lines, so the file and the query cannot be compared \
             line for line: {row:?}"
        );
        out.push_str(&row);
        out.push('\n');
    }
    out
}

async fn snapshot(pool: &PgPool) -> String {
    let mut tx = pool.begin().await.expect("begin");
    let out = snapshot_in(&mut tx).await;
    tx.rollback().await.expect("rollback");
    out
}

/// One diff operation over lines.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Op {
    Same,
    Del,
    Add,
}

/// A unified-style line diff of `expected` (the committed file) against
/// `actual` (the fresh database), or `None` when they are equal. Common
/// leading and trailing lines are trimmed before an LCS over the rest, so a
/// few changed rows in a few thousand cost a few thousand cells, not millions.
fn line_diff(expected: &str, actual: &str) -> Option<String> {
    if expected == actual {
        return None;
    }
    let a: Vec<&str> = expected.lines().collect();
    let b: Vec<&str> = actual.lines().collect();
    let prefix = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let suffix = a[prefix..]
        .iter()
        .rev()
        .zip(b[prefix..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let (ma, mb) = (&a[prefix..a.len() - suffix], &b[prefix..b.len() - suffix]);

    let mut ops: Vec<Op> = vec![Op::Same; prefix];
    if ma.len().saturating_mul(mb.len()) <= 25_000_000 {
        // lcs[i][j] = LCS length of ma[i..] and mb[j..].
        let w = mb.len() + 1;
        let mut lcs = vec![0u32; (ma.len() + 1) * w];
        for i in (0..ma.len()).rev() {
            for j in (0..mb.len()).rev() {
                lcs[i * w + j] = if ma[i] == mb[j] {
                    lcs[(i + 1) * w + j + 1] + 1
                } else {
                    lcs[(i + 1) * w + j].max(lcs[i * w + j + 1])
                };
            }
        }
        let (mut i, mut j) = (0, 0);
        while i < ma.len() || j < mb.len() {
            if i < ma.len() && j < mb.len() && ma[i] == mb[j] {
                ops.push(Op::Same);
                i += 1;
                j += 1;
            } else if i < ma.len() && (j == mb.len() || lcs[(i + 1) * w + j] >= lcs[i * w + j + 1])
            {
                // Deletions before insertions, as unified diffs print them.
                ops.push(Op::Del);
                i += 1;
            } else {
                ops.push(Op::Add);
                j += 1;
            }
        }
    } else {
        ops.extend(std::iter::repeat_n(Op::Del, ma.len()));
        ops.extend(std::iter::repeat_n(Op::Add, mb.len()));
    }
    ops.extend(std::iter::repeat_n(Op::Same, suffix));

    // Walk the ops, emitting hunks with two lines of context.
    const CONTEXT: usize = 2;
    let mut text = format!("--- {COMMITTED_PATH} (committed)\n+++ fresh migrated database\n");
    let mut emitted = 0usize;
    let (mut ia, mut ib) = (0usize, 0usize);
    let mut k = 0usize;
    while k < ops.len() {
        if ops[k] == Op::Same {
            ia += 1;
            ib += 1;
            k += 1;
            continue;
        }
        // A hunk: CONTEXT lines before the first change, and it runs on
        // until more than 2 * CONTEXT unchanged lines separate two changes.
        let back = (0..k)
            .rev()
            .take(CONTEXT)
            .take_while(|&x| ops[x] == Op::Same)
            .count();
        let mut end = k;
        let mut run_start: Option<usize> = None;
        while end < ops.len() {
            if ops[end] == Op::Same {
                let start = *run_start.get_or_insert(end);
                if end - start + 1 > CONTEXT * 2 {
                    break;
                }
            } else {
                run_start = None;
            }
            end += 1;
        }
        let end = match run_start {
            Some(start) => (start + CONTEXT).min(end),
            None => end,
        };
        let (mut ha, mut hb) = (ia - back, ib - back);
        let span = &ops[k - back..end];
        let len_a = span.iter().filter(|o| **o != Op::Add).count();
        let len_b = span.iter().filter(|o| **o != Op::Del).count();
        text.push_str(&format!("@@ -{},{len_a} +{},{len_b} @@\n", ha + 1, hb + 1));
        for op in span {
            if emitted >= MAX_DIFF_LINES {
                text.push_str("... (diff truncated)\n");
                return Some(text);
            }
            let line = match op {
                Op::Same => {
                    let l = format!("  {}\n", a.get(ha).copied().unwrap_or(""));
                    ha += 1;
                    hb += 1;
                    l
                }
                Op::Del => {
                    let l = format!("- {}\n", a[ha]);
                    ha += 1;
                    l
                }
                Op::Add => {
                    let l = format!("+ {}\n", b[hb]);
                    hb += 1;
                    l
                }
            };
            text.push_str(&line);
            emitted += 1;
        }
        ia = ha;
        ib = hb;
        k = end;
    }
    if expected.ends_with('\n') != actual.ends_with('\n') {
        text.push_str("\\ the final newline differs\n");
    }
    Some(text)
}

/// What a failing run prints.
fn failure_report(diff: &str) -> String {
    format!(
        "The database's authority surface (definers, RLS, grants, role attributes, triggers) \
         differs from the committed {COMMITTED_PATH}.\n\
         Lines marked - are in the committed file only; lines marked + are on a fresh \
         migrated database only.\n\n{diff}\n\
         If the change is intended, regenerate the file and commit it in the same pull request:\n\n    \
         {REGENERATE}\n"
    )
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_committed_snapshot_matches_a_fresh_migrated_database(pool: PgPool) {
    let actual = snapshot(&pool).await;

    let db: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(&pool)
        .await
        .expect("current_database");
    assert!(
        !actual.contains(&db),
        "the snapshot names this database ({db}), so another database cannot reproduce it"
    );

    let path = committed_file();
    let committed = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "read {}: {e}\nGenerate it with:\n\n    {REGENERATE}\n",
            path.display()
        )
    });
    if let Some(diff) = line_diff(&committed, &actual) {
        panic!("{}", failure_report(&diff));
    }
}

/// One authority change, applied on the admin connection inside the
/// snapshot's rolled-back transaction, with the text the diff must show.
struct Mutation {
    what: &'static str,
    /// Run with the simple protocol, so it may hold several statements.
    sql: String,
    /// For each entry, one `+` line must contain every one of its strings.
    added: Vec<Vec<String>>,
    /// When the change alters an existing row, one `-` line must contain
    /// every one of these.
    removed: Option<Vec<String>>,
}

fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| (*x).to_string()).collect()
}

/// Why the snapshot of a database changed by `m` does not show `m`, if it
/// does not.
fn probe_failure(m: &Mutation, baseline: &str, changed: &str) -> Option<String> {
    let Some(diff) = line_diff(baseline, changed) else {
        return Some(format!("{} left the snapshot unchanged", m.what));
    };
    let report = failure_report(&diff);
    for needles in &m.added {
        if !diff
            .lines()
            .any(|l| l.starts_with("+ ") && needles.iter().all(|n| l.contains(n.as_str())))
        {
            return Some(format!(
                "{}: no + line names the changed row (all of {needles:?}):\n{report}",
                m.what
            ));
        }
    }
    if let Some(removed) = &m.removed {
        if !diff
            .lines()
            .any(|l| l.starts_with("- ") && removed.iter().all(|n| l.contains(n.as_str())))
        {
            return Some(format!(
                "{}: no - line shows the row as it was (all of {removed:?}):\n{report}",
                m.what
            ));
        }
    }
    if !diff.lines().any(|l| l.starts_with("@@ -")) {
        return Some(format!(
            "{}: the diff has no hunk header:\n{report}",
            m.what
        ));
    }
    if !report.contains(REGENERATE) {
        return Some(format!(
            "{}: the failure report omits the regeneration command:\n{report}",
            m.what
        ));
    }
    eprintln!("--- {} ---\n{report}", m.what);
    None
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_authority_change_fails_the_snapshot_with_a_readable_diff(pool: PgPool) {
    let baseline = snapshot(&pool).await;
    assert!(
        baseline.lines().count() > 100,
        "the snapshot of a migrated database has the migrations' functions, policies and \
         grants; got:\n{baseline}"
    );
    assert_eq!(
        line_diff(&baseline, &snapshot(&pool).await),
        None,
        "two runs on one database differ, so the snapshot is not deterministic"
    );

    // Shapes the migrations must have for the probes below to bite.
    let claims_policy: String = sqlx::query_scalar(
        "SELECT policyname::text FROM pg_policies \
         WHERE schemaname = 'public' AND tablename = 'claims' \
         ORDER BY policyname COLLATE \"C\" LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .expect("claims has an RLS policy");
    let force: bool = sqlx::query_scalar(
        "SELECT relforcerowsecurity FROM pg_class WHERE oid = 'public.claims'::regclass",
    )
    .fetch_one(&pool)
    .await
    .expect("claims RLS flags");
    let claims_trigger: String = sqlx::query_scalar(
        "SELECT tgname::text FROM pg_trigger \
         WHERE tgrelid = 'public.claims'::regclass AND NOT tgisinternal AND tgenabled <> 'D' \
         ORDER BY tgname COLLATE \"C\" LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .expect("claims has an enabled user trigger");
    // An invoker plpgsql trigger function behind an enabled claims trigger:
    // the guards that refuse a cross-tenant write are of this shape.
    let guard_fn: String = sqlx::query_scalar(
        "SELECT p.proname::text FROM pg_trigger t \
         JOIN pg_proc p ON p.oid = t.tgfoid \
         JOIN pg_language l ON l.oid = p.prolang \
         WHERE t.tgrelid = 'public.claims'::regclass AND NOT t.tgisinternal \
           AND t.tgenabled <> 'D' AND l.lanname = 'plpgsql' AND p.pronargs = 0 \
           AND NOT p.prosecdef \
         ORDER BY p.proname COLLATE \"C\" LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .expect("claims has an invoker plpgsql trigger function");
    // A view kept under its base tables' RLS only by security_invoker.
    let (invoker_view, invoker_option): (String, String) = sqlx::query_as(
        "SELECT c.relname::text, o FROM pg_class c CROSS JOIN LATERAL unnest(c.reloptions) o \
         WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'v' \
           AND o IN ('security_invoker=true', 'security_invoker=on') \
         ORDER BY c.relname COLLATE \"C\" LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .expect("a public view carries security_invoker");
    // epigraph_bypass() is an INVOKER helper that the policies call: its body
    // decides who bypasses them, so the invoker function rows must pin it.
    assert!(
        baseline
            .lines()
            .any(|l| l.starts_with("function | epigraph_bypass() | ")
                && l.contains("security=invoker")),
        "the snapshot has no invoker row for epigraph_bypass():\n{baseline}"
    );
    assert!(
        baseline
            .lines()
            .any(|l| l.starts_with("policy | ") && l.contains("epigraph_bypass()")),
        "no policy calls epigraph_bypass(), so its probe no longer shows a policy helper"
    );
    // The application role's claims grant row, if the migrations give it one,
    // is the row the GRANT probe must show changing.
    let app_claims_grant = "grant | table | claims | epigraph_app | ";
    let had_app_claims_grant = baseline.lines().any(|l| l.starts_with(app_claims_grant));
    // Roles are cluster-wide: a per-process name keeps two concurrent runs of
    // this test from contending (the role is rolled back with its probe).
    let new_role = format!("authority_snapshot_probe_{}", std::process::id());

    let mutations = [
        Mutation {
            what: "a new RLS policy",
            sql: "CREATE POLICY authority_snapshot_probe ON public.claims \
                  FOR SELECT TO epigraph_app USING (true)"
                .into(),
            added: vec![strs(&[
                "policy | claims | authority_snapshot_probe | PERMISSIVE | SELECT",
                "roles=epigraph_app",
                "using=true",
            ])],
            removed: None,
        },
        Mutation {
            what: "an altered RLS policy (its roles)",
            sql: format!("ALTER POLICY {claims_policy} ON public.claims TO epigraph_seed"),
            added: vec![vec![
                format!("policy | claims | {claims_policy} | "),
                "roles=epigraph_seed".into(),
            ]],
            removed: Some(vec![format!("policy | claims | {claims_policy} | ")]),
        },
        Mutation {
            what: "a grant to the application role",
            sql: "GRANT ALL ON public.claims TO epigraph_app".into(),
            added: vec![strs(&[app_claims_grant, "TRUNCATE"])],
            removed: had_app_claims_grant.then(|| vec![app_claims_grant.to_string()]),
        },
        Mutation {
            what: "a flipped FORCE ROW LEVEL SECURITY",
            sql: format!(
                "ALTER TABLE public.claims {}FORCE ROW LEVEL SECURITY",
                if force { "NO " } else { "" }
            ),
            added: vec![vec![
                "table | claims | ".into(),
                format!("force_rls={}", !force),
            ]],
            removed: Some(vec![
                "table | claims | ".into(),
                format!("force_rls={force}"),
            ]),
        },
        Mutation {
            what: "a new SECURITY DEFINER function",
            sql: "CREATE FUNCTION public.authority_snapshot_probe() RETURNS int \
                  LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp \
                  AS 'SELECT 1'"
                .into(),
            added: vec![strs(&[
                "function | authority_snapshot_probe() | owner=<migrator> | security=definer \
                 | lang=sql | leakproof=false | md5=",
                "config=search_path=pg_catalog, pg_temp",
                "public_execute=true",
            ])],
            removed: None,
        },
        Mutation {
            what: "a re-bodied INVOKER policy helper (epigraph_bypass() always true)",
            sql: "CREATE OR REPLACE FUNCTION public.epigraph_bypass() RETURNS boolean \
                  LANGUAGE sql STABLE PARALLEL SAFE AS $$ SELECT true $$"
                .into(),
            added: vec![strs(&[
                "function | epigraph_bypass() | ",
                "security=invoker",
            ])],
            removed: Some(strs(&[
                "function | epigraph_bypass() | ",
                "security=invoker",
            ])),
        },
        Mutation {
            what: "a no-op'd INVOKER trigger function on claims",
            sql: format!(
                "CREATE OR REPLACE FUNCTION public.{guard_fn}() RETURNS trigger \
                 LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$"
            ),
            added: vec![vec![format!("function | {guard_fn}() | "), "md5=".into()]],
            removed: Some(vec![format!("function | {guard_fn}() | ")]),
        },
        Mutation {
            what: "a new role with BYPASSRLS and a grant",
            sql: format!(
                "CREATE ROLE {new_role} NOLOGIN BYPASSRLS; \
                 GRANT SELECT ON public.claims TO {new_role}"
            ),
            added: vec![
                vec![format!("role | {new_role} | "), "bypassrls=true".into()],
                vec![format!("grant | table | claims | {new_role} | SELECT")],
            ],
            removed: None,
        },
        Mutation {
            what: "a view's security_invoker reset",
            sql: format!("ALTER VIEW public.{invoker_view} RESET (security_invoker)"),
            added: vec![vec![format!("view | {invoker_view} | view | ")]],
            removed: Some(vec![
                format!("view | {invoker_view} | view | "),
                invoker_option,
            ]),
        },
        Mutation {
            what: "a role setting for this database",
            sql: "DO $$ BEGIN EXECUTE format(\
                  'ALTER ROLE epigraph_app IN DATABASE %I SET row_security = off', \
                  current_database()); END $$"
                .into(),
            added: vec![strs(&[
                "setting | epigraph_app | this database | row_security=off",
            ])],
            removed: None,
        },
        Mutation {
            what: "a database privilege for the application role",
            sql: "DO $$ BEGIN EXECUTE format(\
                  'GRANT CREATE ON DATABASE %I TO epigraph_app', current_database()); END $$"
                .into(),
            added: vec![strs(&[
                "grant | database | (this database) | epigraph_app | CREATE",
            ])],
            removed: None,
        },
        Mutation {
            what: "a disabled trigger on claims",
            sql: format!("ALTER TABLE public.claims DISABLE TRIGGER {claims_trigger}"),
            added: vec![vec![format!(
                "trigger | claims | {claims_trigger} | enabled=D | "
            )]],
            removed: Some(vec![format!(
                "trigger | claims | {claims_trigger} | enabled=O | "
            )]),
        },
        Mutation {
            what: "a role attribute (rolled back, so no other test sees it)",
            sql: "ALTER ROLE epigraph_seed CREATEDB".into(),
            added: vec![strs(&["role | epigraph_seed | ", "createdb=true"])],
            removed: Some(strs(&["role | epigraph_seed | ", "createdb=false"])),
        },
    ];

    let mut failures = Vec::new();
    for m in &mutations {
        let mut tx = pool.begin().await.expect("begin");
        sqlx::raw_sql(&m.sql)
            .execute(&mut *tx)
            .await
            .unwrap_or_else(|e| panic!("{}: {}: {e}", m.what, m.sql));
        let changed = snapshot_in(&mut tx).await;
        tx.rollback().await.expect("rollback");
        failures.extend(probe_failure(m, &baseline, &changed));
    }
    assert!(
        failures.is_empty(),
        "{} of {} authority changes are not shown by the snapshot:\n\n{}",
        failures.len(),
        mutations.len(),
        failures.join("\n\n")
    );

    // The mutations were rolled back: the database is as migrated again.
    assert_eq!(
        line_diff(&baseline, &snapshot(&pool).await),
        None,
        "a probe mutation survived its rollback"
    );
}

#[test]
fn line_diff_shows_context_and_both_sides_of_a_changed_line() {
    let a = "h\n1\n2\n3\n4\n5\n6\n7\n8\n9\n";
    let b = "h\n1\n2\n3\nfour\n5\n6\n7\n8\n9\nten\n";
    let diff = line_diff(a, b).expect("differs");
    assert_eq!(
        diff,
        "--- docs/tenancy/authority-snapshot.txt (committed)\n\
         +++ fresh migrated database\n\
         @@ -3,5 +3,5 @@\n  2\n  3\n- 4\n+ four\n  5\n  6\n\
         @@ -9,2 +9,3 @@\n  8\n  9\n+ ten\n"
    );
    assert_eq!(line_diff(a, a), None);
    let eol = line_diff("x\n", "x").expect("a lost final newline is a difference");
    assert!(eol.contains("final newline differs"), "{eol}");
}
