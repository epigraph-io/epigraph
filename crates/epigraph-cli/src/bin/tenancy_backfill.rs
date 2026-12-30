//! `epigraph-tenancy-backfill` — the batched, resumable backfill that gives
//! every pre-existing row an explicit tenancy declaration, plus the `verify`
//! subcommand whose exit code is the deploy pre-flight.
//!
//! Status: `run` is one-shot; see the crates/epigraph-cli README
//! classification. `verify` is the standing deploy pre-flight, which is why
//! the README classifies the binary `admin`.
//!
//! # What it stamps, and why not `world` or `seed`
//!
//! Plan D2: *"the backfill sets explicit `public` for every pre-existing row,
//! `owner_group_id` = the author's personal group"*. Those rows were already
//! world-readable, so declaring `public` is a no-op rather than a new
//! disclosure — but a public row still has an OWNER, and `world` is a shape
//! constant, not an owner (§2.3).
//!
//! **This is not the seed group.** PR-12's scope recon says "stamp the SEED
//! group, not `world`"; that is wrong for this binary, and wrong in the
//! dangerous direction. Seed is migration **074 arm 4**'s `epigraph_seed`-ROLE
//! escape hatch, which exists so ~160 test-fixture `INSERT`s need not be
//! rewritten — and 074 is PR-16, not PR-12. Migration `062_tenancy_columns.sql`
//! says so in its own words: *"Migration 074 arm 4 stamps THIS"*. Stamping seed
//! here would still satisfy acceptance A4 literally (seed ≠ world), so no
//! acceptance query in the plan would catch it — and every claim would end up
//! owned by a group with **zero `group_memberships` rows by design**, i.e.
//! unreadable by its own author once PR-17 turns the predicate on.
//!
//! # The ordering decision this binary depends on
//!
//! **Migration 070 is applied BEFORE this runs.** The consequence is the whole
//! design: 070 arm (d) `claims_propagate_tenancy` is an `AFTER UPDATE ... FOR
//! EACH STATEMENT` trigger on `claims`, and this binary's own
//! `UPDATE claims SET owner_group_id = …` **is** that event. The derived
//! tables and `edges` are therefore stamped by the trigger, inside the same transaction, and this binary owes them no arm of
//! its own — only a residual check that the trigger did its job.
//!
//! Had the backfill run first, it would have owed its own propagation walk, and
//! PR-12's "each of the eight §2.4 tables inherits correctly" test would have
//! been testing the backfill rather than the trigger it is meant to pin.
//!
//! # Resumability
//!
//! `tenancy_backfill_progress` (migration 062, already seeded with one row per
//! tier-A entity) is keyed on `entity` with a `last_id` cursor. The cursor is
//! advanced **in the same transaction as the batch it describes**, not once per
//! entity — otherwise a `kill -9` mid-entity replays rows that were already
//! stamped. Replay is harmless for the stamping itself (every UPDATE is guarded
//! by `owner_group_id = <world>`), but re-firing arm (d) over already-propagated
//! rows is wasted work the cursor exists to avoid.
//!
//! `FOR UPDATE SKIP LOCKED` on the batch selection, per the acceptance line.
//!
//! **THIS BINARY IS SINGLE-OPERATOR. `SKIP LOCKED` DOES NOT MAKE IT
//! CONCURRENT.** An earlier revision of this comment claimed "two operators
//! running this concurrently divide the work instead of blocking". They do not:
//! both processes read and write the SAME `tenancy_backfill_progress.last_id`,
//! and the cursor advances to the last id RETURNED, so rows skipped because a
//! peer held their locks are stepped over and — the cursor being forward-only —
//! never revisited. `SKIP LOCKED` is here for the reason it is actually good
//! for: a batch does not block behind an unrelated application transaction
//! holding a row lock. Run one operator.
//!
//! The residual is what makes even that safe: `backfill_claims` re-measures
//! after its walk and RESETS `last_id` to NULL if anything is left, so a re-run
//! genuinely retries rather than looking complete.
//!
//! # Legacy `ownership` rows — retired in PR-22
//!
//! This binary used to carry a `transcribe_legacy_ownership` pass and two
//! `verify` checks over the `ownership` table. Migration 084 retires that table,
//! and its second pre-flight now holds the gate those checks held: it refuses to
//! drop the table while any non-public row lacks a `tenancy_transcription_log`
//! entry. See the comment where the pass used to live for why that ordering is
//! what makes the retirement safe.
//!
//! # `verify` keys on LIVE COUNTS, not on the `complete` boolean
//!
//! Migration 062 demotes that flag explicitly: *"DEMOTED TO OBSERVABILITY:
//! migration 075's guard is LIVE COUNTS, not this table's boolean, because a
//! boolean `complete` flag is hand-flippable by an on-call trying to unblock a
//! deploy at 2 a.m."* `verify` therefore recomputes, prints offending ids, and
//! exits non-zero on any residual. The boolean is reported, never trusted.
//!
//! # An author tied to an operator is stamped to the OPERATOR's group
//!
//! Operator binding (migration 122) ties every writing agent to one human
//! operator through `operator_links`. The owner this binary stamps follows that
//! tie: an author with a link of ANY state (live or retired) is stamped to the
//! link's `operator_group_id`; only an author with no link falls back to its own
//! personal group ([`owner_group_sql`]). The fallback is kept on purpose, so a
//! run before the legacy authors are tied still declares every row, and
//! `verify` still FAILS on any world-owned residue either way. Rows an earlier
//! run already stamped to a linked author's own personal group are not world-
//! owned, so this binary never revisits them: `verify` REPORTS them (never a
//! failure), and `epigraph-operator reown-linked` moves them.
//!
//! Runtime `sqlx::query` / `query_scalar` throughout — never the compile-time
//! macros — so no `.sqlx/` cache entry is needed and `SQLX_OFFLINE=true` builds.
//!
//! # Set-based, and bounded
//!
//! Each claims batch resolves the target group ONCE PER DISTINCT AUTHOR of the
//! batch (a CTE map `author -> group`), then updates the batch's rows with one
//! join. An earlier form evaluated the resolver as a correlated subquery per
//! ROW, twice (the SET and the guard); on production that was the dominant cost
//! of a batch. Derived rows follow through 070's arm (d), which is a
//! STATEMENT-level trigger: one UPDATE per derived table per batch, joined to
//! the batch's transition table, however many claims the batch holds. The
//! agent-keyed arm (`recall_events`) is batched and cursored the same way
//! instead of one unbounded UPDATE.
//!
//! # `perspectives` and `communities` are instance-wide registries, like `frames` and `contexts`
//!
//! Migration 077 names four instance-wide registries (`frames`, `contexts`,
//! `perspectives`, `communities`) and gives them, and only them, a WITH CHECK
//! arm that admits `('public', world)`. This binary stamps none of the four:
//! `run` does not re-own a row and `verify` does not count a world-owned one as
//! residue ([`INSTANCE_WIDE_REGISTRIES`]).
//!
//! Every writer of `perspectives` declares `TenancyDecl::instance_wide()`
//! (`('public', world)`) on purpose: `PerspectiveRepository::create` (and,
//! before migration 267 moved the per-evidence / per-edge keys onto
//! `mass_functions`' own slot, the two synthetic-row writers). Migration 077's
//! registry WITH CHECK admits exactly that declaration, and a perspective is a
//! lens, not authored content. So `run` does not re-own a perspective and `verify` does not count
//! a world-owned one as residue. An earlier revision walked `perspectives` as
//! an agent-keyed arm on `owner_agent_id`; once the DS auto-wire began
//! recording an `owner_agent_id` on the synthetic perspectives, every
//! perspective an operator-linked agent wrote failed `verify` until a re-run
//! moved it into the operator's group, against the writers' declaration.
//! `--entity perspectives` is still accepted and does nothing.
//!
//! `communities` has one writer, `CommunityRepository::create`, and it declares
//! the row instance-wide on purpose: the community's projected group (migration
//! 068, id-preserving) "is not the owner of the registry row", because a
//! community's directory entry is how others decide whether to join it. An
//! earlier revision re-stamped every world-owned community to
//! `('public', communities.id)`, and `verify` counted every world-owned
//! community as residue in every mode, so each community created after a run
//! failed the deploy pre-flight until a re-run moved it into its own group,
//! against the writer's declaration. The plan assigns `communities` no
//! derivation at all; that arm was this binary's own. `--entity communities` is
//! still accepted and does nothing.
//!
//! Rows an earlier revision already moved (perspectives into an operator's
//! group, communities into their own group) stay where they are. They are still
//! `visibility = 'public'`, so no reader distinguishes them from world-owned
//! rows; migrations 115 and 117 let their owner group DELETE or UPDATE them,
//! where nobody could for a world-owned row.
//!
//! # `--legacy-owner operator|platform` (required on `run`)
//!
//! Who owns the LEGACY corpus is an operator decision this binary does not
//! make. `operator`: a world-owned row of an author linked to a human (live OR
//! retired) goes to that operator's group, an unlinked author's to its own
//! personal group (the behaviour above). `platform`: only rows of authors with
//! a LIVE link to a registered human operator are stamped (to that operator's
//! group), and a registered human operator's OWN rows (to its personal group);
//! rows of retired-linked and unlinked authors STAY world-owned, as the
//! platform corpus, and so do their derived rows. The batch selection itself is
//! filtered in `platform` mode, so the walk never revisits the platform corpus.
//! `verify` takes the same flag (optional; without it the check is the strict
//! one, "no world-owned residue"): under `platform` it fails only on
//! world-owned rows that SHOULD have moved and reports the platform corpus.
//!
//! `--entity <name>` runs one arm alone (e.g. `recall_events` without the
//! claims walk). `--entity registry-edges` re-meets every edge with a
//! non-public frame, context, perspective or community endpoint (migration
//! 258; see [`registry_edge_remeet`]); its `--dry-run` lists what it would
//! re-meet, by relationship and transition, and what it holds or skips (an
//! edge with a dangling endpoint). Below 258 it refuses to write, and its dry
//! run measures what 258's section 4 will re-tenant. `--max-runtime <90m|2h|3600s>` stops cleanly BETWEEN batches
//! once the budget is spent and exits 3 ("partial, re-run to resume"); the
//! cursor of every committed batch is already persisted.
//!
//! Usage:
//!     epigraph-tenancy-backfill run --legacy-owner operator|platform [--batch-size 5000]
//!         [--dry-run]
//!         [--entity claims|communities|perspectives|recall-events|registry-edges]
//!         [--max-runtime 2h]
//!     epigraph-tenancy-backfill verify [--legacy-owner operator|platform]
//!
//! Exit codes: 0 complete; 1 failed, or `verify` found residue; 3 stopped by
//! `--max-runtime` (partial, resumable).

use clap::{Parser, Subcommand};
use sqlx::{PgPool, Row};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// The role migrations 070/071 re-own their `SECURITY DEFINER` bodies to, and
/// the role `epigraph_definer_bypass()` (migration 067) tests membership of.
const MAINTENANCE_ROLE: &str = "epigraph_maintenance";

/// Migration 251's NOLOGIN owner of the retracted-BBA grant ledger, and the
/// registered definer it took over from the maintenance role (194's helper,
/// which reads the ledger only that owner may). [`verify_bba_guard_owner`]
/// checks that role, its three functions and the ledger in full.
const LEDGER_OWNER_ROLE: &str = "epigraph_bba_guard_owner";
const LEDGER_OWNED_DEFINERS: &[&str] = &["epigraph_mf_purge_granted"];

/// The world group: a SHAPE CONSTANT, never an owner (plan §2.3).
const WORLD: Uuid = Uuid::nil();

/// The instance-wide registries (migration 077 section 2b): their writers
/// declare `('public', world)` on purpose, so this binary stamps none of them,
/// `verify` does not count their world-owned rows, and `settle_remaining`
/// settles their progress rows. See the module doc, "`perspectives` and
/// `communities` are instance-wide registries".
const INSTANCE_WIDE_REGISTRIES: &[&str] = &["frames", "contexts", "perspectives", "communities"];

/// What `run --entity perspectives|communities` (and its dry run) says instead
/// of walking `table`.
fn instance_wide_note(table: &str) -> String {
    format!(
        "{table} is an instance-wide registry (its writers declare ('public', world)); \
         nothing to stamp."
    )
}

/// Resolve an agent's personal group, as a correlated scalar subquery over an
/// `{agent}` expression the caller substitutes.
///
/// **Two ways to identify a personal group, and both are needed.** The
/// canonical one is `AgentRepository::ensure_personal_group`'s deterministic
/// `did:epigraph:personal:<agent uuid>` key. But that is a convention; the
/// semantics are `kind = 'personal'` created by this agent, and there are
/// personal groups in this tree that do not carry the canonical key — every
/// copy of `tests/viewer_fixture.rs::seed_agent_with_group` mints one as
/// `did:epigraph:test:<label>:<agent>`. Matching only the did_key would leave
/// those claims unstamped and `verify` failing against a group that plainly
/// exists.
///
/// `ORDER BY` puts the canonical key first so a database carrying both
/// resolves deterministically. Kept as one constant so migration 071's shim and
/// this binary cannot drift apart on the definition.
fn personal_group_sql(agent_expr: &str) -> String {
    format!(
        "(SELECT g.id FROM groups g
           WHERE (g.did_key = 'did:epigraph:personal:' || {agent_expr}::text)
              OR (g.kind = 'personal' AND g.created_by_agent_id = {agent_expr})
           ORDER BY (g.did_key = 'did:epigraph:personal:' || {agent_expr}::text) DESC,
                    g.created_at ASC
           LIMIT 1)"
    )
}

/// The owner the backfill stamps for an `{agent}` expression: the group of the
/// author's `operator_links` row (ANY state: a retired identity's work belongs
/// to its operator too), else the author's own personal group
/// ([`personal_group_sql`]), else NULL (the row is left for `verify` to name).
///
/// `operator_links` is FORCEd with a SELECT policy that admits a maintenance
/// session (`epigraph_definer_bypass()`), which is the only kind of session
/// this binary runs on (`MaintenancePool`).
fn owner_group_sql(agent_expr: &str) -> String {
    format!(
        "COALESCE((SELECT l.operator_group_id FROM operator_links l \
                    WHERE l.agent_id = {agent_expr}), {})",
        personal_group_sql(agent_expr)
    )
}

/// Who owns the legacy corpus (see the module doc). No default on `run`.
#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum LegacyOwner {
    /// Linked authors' rows (any link state) go to the operator's group;
    /// unlinked authors' to their own personal group.
    Operator,
    /// Only LIVE-linked authors' rows move; the rest stay world-owned (the
    /// platform corpus).
    Platform,
}

/// The authors a `platform` run stamps: holders of a LIVE link to a registered
/// human operator (migration 122), AND the registered human operators
/// themselves (review C3). A human is bound on its own (122 arm (a)) and has no
/// `operator_links` row of its own, so a filter on live links alone left the
/// operator's OWN legacy rows in the platform corpus; the D1 default keeps
/// them his ("the operator's own backlog ... stay his"). A subquery the planner
/// evaluates once.
const PLATFORM_STAMPED_AUTHORS: &str = "(SELECT l.agent_id FROM operator_links l \
     WHERE NOT l.retired AND public.epigraph_is_human_operator(l.operator_id) \
     UNION SELECT h.agent_id FROM human_operators h \
     WHERE public.epigraph_is_human_operator(h.agent_id))";

/// The batch-selection filter for `mode` on an `{agent}` expression.
fn author_filter(mode: LegacyOwner, agent_expr: &str) -> String {
    match mode {
        LegacyOwner::Operator => "TRUE".to_string(),
        LegacyOwner::Platform => format!("{agent_expr} IN {PLATFORM_STAMPED_AUTHORS}"),
    }
}

/// The author the claims arm classifies the claim aliased `alias` by: the
/// ORIGIN author of its supersede chain
/// (`epigraph_cli::operator::tables::origin_author_sql`), never a successor's
/// credit. A supersede successor is credited to the agent that wrote it (a
/// custodial one to the custodian, a registered human operator), but it
/// restates its predecessor's claim, so it is selected, counted and stamped
/// as that claim is: platform corpus stays corpus, and an `operator` run
/// stamps it to the group its predecessor goes to. A claim that supersedes
/// nothing is its own origin; the CASE spares those rows the chain walk.
fn claim_author_sql(alias: &str) -> String {
    format!(
        "(CASE WHEN {alias}.supersedes IS NULL THEN {alias}.agent_id ELSE {} END)",
        epigraph_cli::operator::tables::origin_author_sql(&format!("{alias}.id"))
    )
}

/// The owner a batch stamps for `mode` on an `{agent}` expression (NULL: leave
/// the row as it is). Under `platform`: a live-linked author's operator group,
/// or, for a registered human operator, its own personal group.
fn owner_sql(mode: LegacyOwner, agent_expr: &str) -> String {
    match mode {
        LegacyOwner::Operator => owner_group_sql(agent_expr),
        LegacyOwner::Platform => format!(
            "COALESCE((SELECT l.operator_group_id FROM operator_links l \
                        WHERE l.agent_id = {agent_expr} AND NOT l.retired \
                          AND public.epigraph_is_human_operator(l.operator_id)), \
                      CASE WHEN public.epigraph_is_human_operator({agent_expr}) \
                           THEN {} END)",
            personal_group_sql(agent_expr)
        ),
    }
}

/// The 25 tier-A entities, exactly as `migrations/062_tenancy_columns.sql`
/// seeds them into `tenancy_backfill_progress`, less the two harvester tables
/// migration 354 dropped (with their progress rows), plus `claim_embeddings`,
/// which migration 420 added and seeds a progress row for: 24.
///
/// **25, not 24.** `docs/tenancy/HANDOFF.md` §4 M4 says "row counts across the
/// 24 tier-A tables"; 062's array and the seeded table both say 25 (verified:
/// `SELECT count(*) FROM tenancy_backfill_progress` = 25). An implementation
/// built against 24 leaves one entity permanently `complete = false` and
/// `verify` fails forever.
const TIER_A: &[&str] = &[
    "claims",
    "evidence",
    "edges",
    "triples",
    "entity_mentions",
    "claim_versions",
    "mass_functions",
    "ds_combined_beliefs",
    "ds_bayesian_divergence",
    "claim_frames",
    "challenges",
    "reasoning_traces",
    "experiment_triples",
    "experiment_entity_mentions",
    "claim_clusters",
    "claim_cluster_membership",
    "claim_neighborhood_membership",
    "claim_signature_revocations",
    "claim_embeddings",
    "frames",
    "contexts",
    "perspectives",
    "communities",
    "recall_events",
];

/// The 17 tables 070 arm (c)/(d) stamp from their parent claim, less the
/// provenance table migration 354 dropped, plus `claim_embeddings` (420): 17.
/// This binary never writes them directly; it only checks the residual.
const CLAIM_DERIVED: &[&str] = &[
    "evidence",
    "triples",
    "entity_mentions",
    "claim_versions",
    "mass_functions",
    "ds_combined_beliefs",
    "ds_bayesian_divergence",
    "claim_frames",
    "challenges",
    "reasoning_traces",
    "experiment_triples",
    "experiment_entity_mentions",
    "claim_clusters",
    "claim_cluster_membership",
    "claim_neighborhood_membership",
    "claim_signature_revocations",
    "claim_embeddings",
];

/// The [`TIER_A`] and [`CLAIM_DERIVED`] tables a migration later than this
/// binary's own added, with the migration that creates each. The deploy
/// pre-flight (plan 9.2 step 11c) runs `verify` BEFORE a release's
/// migrations, so on a database below that migration the table does not exist
/// yet. It is skipped with a NOTE (UNCHECKED, not passing), as the deferred
/// definer functions are, instead of failing a correctly sequenced deploy on
/// `relation does not exist`.
const LATE_TABLES: &[(&str, i64)] = &[("claim_embeddings", 420)];

/// `Some(version)` when `table` is a [`LATE_TABLES`] table that does not exist
/// on this database, `version` being the migration that creates it.
async fn late_table_absent(pool: &PgPool, table: &str) -> anyhow::Result<Option<i64>> {
    let Some(&(_, version)) = LATE_TABLES.iter().find(|(t, _)| *t == table) else {
        return Ok(None);
    };
    let present: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
        .bind(format!("public.{table}"))
        .fetch_one(pool)
        .await?;
    Ok((!present).then_some(version))
}

#[derive(Parser, Debug)]
#[command(
    name = "epigraph-tenancy-backfill",
    about = "Batched, resumable tenancy backfill (PR-12). Never run against production without a snapshot."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Stamp every pre-existing row with an explicit tenancy declaration.
    Run {
        /// Rows per batch. The acceptance line specifies 5–10k.
        #[arg(long, default_value_t = 5000)]
        batch_size: i64,
        /// Report what would be stamped without writing.
        #[arg(long)]
        dry_run: bool,
        /// Run ONE entity arm alone (no settle, no final verify).
        #[arg(long, value_enum)]
        entity: Option<Entity>,
        /// Stop cleanly between batches after this long (`90m`, `2h`, `3600s`,
        /// or bare seconds) and exit 3; a re-run resumes from the cursor.
        #[arg(long, value_parser = parse_duration)]
        max_runtime: Option<Duration>,
        /// Who owns the legacy corpus: `operator` (linked authors' rows go to
        /// their operator, unlinked authors' to their own group) or `platform`
        /// (only live-linked authors' rows move). Required: it is an operator
        /// decision, not a default.
        #[arg(long, value_enum)]
        legacy_owner: LegacyOwner,
    },
    /// Deploy pre-flight. Exits non-zero if any entity is incomplete.
    Verify {
        /// Check under this legacy-ownership decision; without it, the strict
        /// check (no world-owned residue at all).
        #[arg(long, value_enum)]
        legacy_owner: Option<LegacyOwner>,
    },
}

/// The entity arms `run --entity` can select.
#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum Entity {
    Claims,
    Communities,
    Perspectives,
    RecallEvents,
    /// Re-meet every edge with a non-public frame, context, perspective or
    /// community endpoint (migration 258).
    RegistryEdges,
}

/// `90m`, `2h`, `3600s`, or bare seconds.
fn parse_duration(raw: &str) -> Result<Duration, String> {
    let raw = raw.trim();
    let (num, mult) = match raw.chars().last() {
        Some('s') => (&raw[..raw.len() - 1], 1),
        Some('m') => (&raw[..raw.len() - 1], 60),
        Some('h') => (&raw[..raw.len() - 1], 3600),
        _ => (raw, 1),
    };
    let n: u64 = num
        .trim()
        .parse()
        .map_err(|_| format!("not a duration: {raw:?} (use e.g. 90m, 2h, 3600s)"))?;
    if n == 0 {
        return Err("the duration must be positive".to_string());
    }
    Ok(Duration::from_secs(n * mult))
}

/// When a `--max-runtime` budget runs out. Checked only BETWEEN batches.
#[derive(Clone, Copy, Debug)]
struct Deadline(Option<Instant>);

impl Deadline {
    fn expired(self) -> bool {
        self.0.is_some_and(|d| Instant::now() >= d)
    }
}

/// How a `run` ended.
#[derive(Debug, PartialEq, Eq)]
enum RunEnd {
    Complete,
    /// `--max-runtime` stopped it between batches; everything committed so far
    /// is kept and the cursors are persisted.
    Partial,
}

/// The exit code for [`RunEnd::Partial`].
const EXIT_PARTIAL: i32 = 3;

/// How one cursored arm's walk ended.
#[derive(Debug, PartialEq, Eq)]
enum Walk {
    /// Nothing the mode stamps is left world-owned.
    Done,
    /// `--max-runtime` stopped it between batches; the cursor is persisted.
    Partial,
    /// A walk that covered the table FROM THE START still left this many rows
    /// world-owned (an author that resolves to no group). The cursor is reset.
    Residue(i64),
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();

    // THE VERIFIER MUST NOT BE ABLE TO PASS VACUOUSLY.
    //
    // Before PR-15 this binary read `DATABASE_URL` and handed it straight to
    // `PgPoolOptions`, bypassing the pool abstraction entirely — no
    // `ScopedPool`, no lease, no `Viewer`. That is tolerable for `run`, which
    // fails loudly if it cannot write. It is not tolerable for `verify`, whose
    // whole contract is a non-zero exit: `verify` counts rows that are *not*
    // yet declared, so on a connection that cannot see undeclared rows the
    // count is zero and it reports success. PR-16's acceptance consumes that
    // exit code as a deploy pre-flight, so a vacuously-green verifier turns
    // that gate into decoration.
    //
    // A `MaintenancePool` is therefore mandatory here rather than merely
    // preferable, and the constructor refuses outright if the connection is
    // unprivileged while any protected table carries row security — the one
    // condition under which the silent-zero could occur.
    //
    // SIZING CHANGED, and the old note claiming otherwise is gone. This bin
    // used to build its own pool with `max_connections(4)`, reasoned as "a
    // single-threaded batch walker, and a large pool against a live cluster is
    // a way to starve the application". `MaintenancePool` is one shared
    // constructor at 11 (10 for work, 1 for the held lease — see its comment),
    // so the cap here rose 4 -> 11. That is acceptable and not merely tolerated:
    // sqlx opens connections lazily, and a single-threaded walker holding one
    // lease and running one statement at a time never opens more than two, so
    // the cap is a ceiling this bin does not approach rather than a workload
    // increase. The trade is one sizing rule across the whole fleet instead of
    // twelve, which is the same reason the DSN rule is centralised.
    let maint = epigraph_cli::MaintenancePool::connect("epigraph-tenancy-backfill")
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let pool = maint.pool().clone();

    match cli.command {
        Command::Run {
            batch_size,
            dry_run,
            entity,
            max_runtime,
            legacy_owner,
        } => {
            let deadline = Deadline(max_runtime.map(|d| Instant::now() + d));
            if run(&pool, batch_size, dry_run, entity, deadline, legacy_owner).await?
                == RunEnd::Partial
            {
                eprintln!(
                    "run: PARTIAL — stopped by --max-runtime between batches; every committed \
                     batch is kept and its cursor persisted. Re-run the same command to resume."
                );
                std::process::exit(EXIT_PARTIAL);
            }
            Ok(())
        }
        Command::Verify { legacy_owner } => {
            let failures = verify(&pool, legacy_owner).await?;
            if failures == 0 {
                println!("verify: OK — every tier-A entity is fully declared.");
                Ok(())
            } else {
                // NON-ZERO EXIT IS THE ENTIRE CONTRACT. `migrations/070`'s
                // header names this exit code as the guard (the plan calls that
                // file 066; README.md pins it at 070), and PR-16's acceptance
                // runs it before its own migration.
                eprintln!(
                    "verify: FAILED — {failures} entity/entities still carry undeclared rows."
                );
                std::process::exit(1);
            }
        }
    }
}

// =============================================================================
// run
// =============================================================================

async fn run(
    pool: &PgPool,
    batch_size: i64,
    dry_run: bool,
    entity: Option<Entity>,
    deadline: Deadline,
    mode: LegacyOwner,
) -> anyhow::Result<RunEnd> {
    if batch_size <= 0 {
        anyhow::bail!("--batch-size must be positive");
    }
    preflight(pool).await?;
    let wants = |e: Entity| entity.is_none_or(|x| x == e);

    // PHASE 0 is not in the plan's *Files* line and is the single largest piece
    // of unlisted work in PR-12. D2 derives every claim's owner from
    // `claims.agent_id`, but a personal group is only ever created by
    // `AgentRepository::ensure_personal_group`, called from the OAuth mint path
    // and the MCP server's agent resolution. Migration 057 documents ~1,198
    // one-shot orphan agents that have never authenticated and therefore have
    // NO personal group. Without this phase the claims arm cannot resolve an
    // owner for their claims and the backfill stalls on batch 1.
    // Only the `operator` decision falls back to an author's personal group;
    // a `platform` run stamps live-linked authors to their operator only.
    if mode == LegacyOwner::Operator && (wants(Entity::Claims) || wants(Entity::RecallEvents)) {
        materialize_personal_groups(pool, dry_run).await?;
    }

    if dry_run {
        for (e, table) in [
            (Entity::Communities, "communities"),
            (Entity::Perspectives, "perspectives"),
        ] {
            if wants(e) {
                println!("dry-run: {}", instance_wide_note(table));
            }
        }
        for (e, table) in [
            (Entity::Claims, "claims"),
            (Entity::RecallEvents, "recall_events"),
        ] {
            if wants(e) {
                let n = residual_for(pool, table, Some(mode)).await?;
                println!(
                    "dry-run: {n} {table} row(s) would be stamped under --legacy-owner \
                     {mode:?}; no writes performed."
                );
            }
        }
        if wants(Entity::RegistryEdges) {
            remeet_registry_edges(pool, true, entity.is_some()).await?;
        }
        // Only a full run settles (`settle_remaining`).
        if entity.is_none() {
            let arms = OracleArms::of(pool).await?;
            let WorldEdgeTotals {
                restamped,
                dangling,
            } = settle_world_edges_with_private_endpoints(pool, arms, false).await?;
            println!(
                "dry-run: edges: would re-stamp {restamped} world-owned edge(s) onto a \
                 non-public endpoint to their endpoints' meet; {dangling} skipped with a \
                 missing endpoint. (Counted on the rows as they are: the claims and \
                 registry-edges steps, which run first, can re-stamp some of them.)"
            );
        }
        return Ok(RunEnd::Complete);
    }

    // A single-entity run reports its own residue by exit code (review C2): a
    // runbook loop reading 0 as "this entity is done" must never read it after
    // a walk that left rows behind. A full run reaches `verify`, which fails.
    let settle = |table: &str, w: Walk| -> anyhow::Result<Option<RunEnd>> {
        match w {
            Walk::Partial => Ok(Some(RunEnd::Partial)),
            Walk::Residue(n) if entity.is_some() => anyhow::bail!(
                "{table}: the walk covered the table from the start and still left {n} \
                 world-owned row(s) whose author resolves to no group; nothing more this \
                 binary can stamp (docs/tenancy.md, 'When the backfill leaves rows behind')"
            ),
            Walk::Done | Walk::Residue(_) => Ok(None),
        }
    };
    if wants(Entity::Claims) {
        if let Some(end) = settle(
            "claims",
            backfill_claims(pool, batch_size, deadline, mode).await?,
        )? {
            return Ok(end);
        }
    }
    // No walk for the registries: see the module doc. A full run settles their
    // progress rows in `settle_remaining`, with `frames` and `contexts`.
    for (e, table) in [
        (Entity::Communities, "communities"),
        (Entity::Perspectives, "perspectives"),
    ] {
        if wants(e) {
            println!("run: {}", instance_wide_note(table));
        }
    }
    if wants(Entity::RecallEvents) {
        let w = backfill_agent_keyed(
            pool,
            "recall_events",
            "agent_id",
            batch_size,
            deadline,
            mode,
        )
        .await?;
        if let Some(end) = settle("recall_events", w)? {
            return Ok(end);
        }
    }
    if wants(Entity::RegistryEdges) {
        remeet_registry_edges(pool, false, entity.is_some()).await?;
    }
    if let Some(e) = entity {
        println!(
            "run: entity {e:?} done (no settle, no verify: run `verify` when every arm is done)."
        );
        return Ok(RunEnd::Complete);
    }

    // The remaining entities are either trigger-propagated (the 17 claim-derived
    // tables and `edges`) or have nothing to derive from (`frames`, `contexts`).
    // Both are settled by measuring the residual, never by asserting.
    settle_remaining(pool, mode).await?;

    let failures = verify(pool, Some(mode)).await?;
    if failures == 0 {
        println!("run: complete — every tier-A entity is fully declared.");
    } else {
        eprintln!("run: finished with {failures} entity/entities still incomplete; see `verify`.");
        std::process::exit(1);
    }
    Ok(RunEnd::Complete)
}

/// Refuse to run against a database that has not had migration 070 applied.
///
/// Fail CLOSED. If arm (d) is absent, the backfill's `UPDATE claims` stamps the
/// root and propagates to NOTHING — leaving 17 derived tables world-owned while
/// `tenancy_backfill_progress` cheerfully reports the claims entity complete.
/// That is a silent half-backfill, and the only cheap moment to catch it is
/// before the first batch.
async fn preflight(pool: &PgPool) -> anyhow::Result<()> {
    let armed: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_trigger
                         WHERE tgname = 'claims_propagate_tenancy'
                           AND tgrelid = 'public.claims'::regclass
                           AND NOT tgisinternal
                           AND tgenabled = 'O')",
    )
    .fetch_one(pool)
    .await?;
    if !armed {
        anyhow::bail!(
            "migration 070's claims_propagate_tenancy trigger is absent or disabled. \
             Apply 070 BEFORE running the backfill: this binary relies on it to \
             propagate to the claim-derived tables and edges. \
             Running without it produces a silent half-backfill."
        );
    }
    Ok(())
}

/// Give every author of a claim a personal group, idempotently.
///
/// Deliberately mirrors `AgentRepository::ensure_personal_group` rather than
/// calling it: that function takes a `&mut PgConnection` and this walk is a set
/// operation over ~1,198 rows. The `did_key` shape
/// (`did:epigraph:personal:<agent uuid>`) is the contract between the two, and
/// it is what migration 071's shim looks the group up by — so a drift here is a
/// drift there. The membership half follows the function's contract since
/// migration 105: a membership is inserted only for an author with NO row of
/// any state in its personal group, and a REVOKED row is left revoked and
/// counted, never revived — see the note on the membership statement.
async fn materialize_personal_groups(pool: &PgPool, dry_run: bool) -> anyhow::Result<()> {
    // The early-return gate covers BOTH statements below, so it must measure
    // both: an author with no personal group AND an author with no membership
    // row of ANY state in it. Keying it on the group alone made the membership
    // repair conditional on unrelated state. An author whose rows are all
    // REVOKED is not "needing repair": that is an operator's decision, counted
    // and reported below, and this binary does not reverse it.
    // Over DISTINCT authors, not over claims rows: the resolver is a correlated
    // subquery, and evaluating it once per claim row was a full pass of it over
    // the whole table (OB6).
    let needing_repair: i64 = sqlx::query_scalar(&format!(
        "SELECT count(*) FROM (
            SELECT c.agent_id FROM (SELECT DISTINCT agent_id FROM claims) c
             WHERE {pg} IS NULL
                OR NOT EXISTS (SELECT 1 FROM group_memberships m
                                WHERE m.group_id = {pg}
                                  AND m.agent_id = c.agent_id)
         ) q",
        pg = personal_group_sql("c.agent_id")
    ))
    .fetch_one(pool)
    .await?;
    let left_revoked: i64 = sqlx::query_scalar(&format!(
        "SELECT count(*) FROM (
            SELECT c.agent_id FROM (SELECT DISTINCT agent_id FROM claims) c
             WHERE {pg} IS NOT NULL
               AND EXISTS (SELECT 1 FROM group_memberships m
                            WHERE m.group_id = {pg} AND m.agent_id = c.agent_id)
               AND NOT EXISTS (SELECT 1 FROM group_memberships m
                                WHERE m.group_id = {pg}
                                  AND m.agent_id = c.agent_id
                                  AND m.revoked_at IS NULL)
         ) q",
        pg = personal_group_sql("c.agent_id")
    ))
    .fetch_one(pool)
    .await?;
    if left_revoked > 0 {
        tracing::warn!(
            authors = left_revoked,
            "claim author(s) hold only REVOKED membership(s) of their personal group; left \
             revoked (reversing a revocation is an operator action, not a backfill side effect)"
        );
    }

    if needing_repair == 0 {
        tracing::info!(
            "personal groups: every claim author already has one, with a live membership"
        );
        return Ok(());
    }
    if dry_run {
        println!(
            "dry-run: {needing_repair} claim author(s) need a personal group or a live membership in it."
        );
        return Ok(());
    }

    let mut tx = pool.begin().await?;
    // The join to `agents` is not decoration: groups.created_by_agent_id is an
    // FK, and claims.agent_id has no FK to agents in this schema, so a claim
    // authored by a since-deleted agent would otherwise fail the insert.
    //
    // Only for agents that have NO personal group under either identification —
    // an agent whose group carries a non-canonical did_key (the test fixtures)
    // must not be given a second one.
    sqlx::query(&format!(
        "INSERT INTO groups (display_name, did_key, public_key, kind, created_by_agent_id)
         SELECT 'personal:' || a.id::text,
                'did:epigraph:personal:' || a.id::text,
                ''::bytea, 'personal', a.id
           FROM (SELECT DISTINCT agent_id FROM claims) c JOIN agents a ON a.id = c.agent_id
          WHERE {} IS NULL
         ON CONFLICT (did_key) DO UPDATE SET updated_at = now()",
        personal_group_sql("a.id")
    ))
    .execute(&mut *tx)
    .await?;

    // ==================================================================
    // SCOPED TO AGENTS WITH NO MEMBERSHIP ROW OF ANY STATE.
    //
    // An earlier revision selected every agent that has ever authored a claim
    // and `DO UPDATE SET revoked_at = NULL, role = 'admin'`, a
    // privilege-RESTORING side effect over the whole agent population. A later
    // one narrowed it to agents with no LIVE membership and dropped the `role`
    // write, so a demotion survived — but it still ended in `DO UPDATE SET
    // revoked_at = NULL`, so a deliberately REVOKED membership was revived by a
    // run of the backfill.
    //
    // Batch F aligns this copy with migration 105's contract for
    // `epigraph_ensure_personal_group`: insert only where the agent holds NO
    // row of any state in its personal group, and `DO NOTHING` on conflict. A
    // revoked-only author is left revoked and counted in the WARN above; its
    // claims are still stamped to the group (the group row exists), which is
    // who owns them — only the author's own membership stays as the operator
    // left it.
    // ==================================================================
    sqlx::query(&format!(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role)
         SELECT {pg}, a.id, ''::bytea, 0, 'admin'
           FROM agents a
          WHERE EXISTS (SELECT 1 FROM claims c WHERE c.agent_id = a.id)
            AND {pg} IS NOT NULL
            AND NOT EXISTS (SELECT 1 FROM group_memberships m
                             WHERE m.group_id = {pg}
                               AND m.agent_id = a.id)
         ON CONFLICT DO NOTHING",
        pg = personal_group_sql("a.id")
    ))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    // `missing` is what was MEASURED, not what was written — log both, because
    // an earlier revision printed "personal groups materialized" on a run whose
    // two statements both affected zero rows.
    tracing::info!(
        authors_needing_repair = needing_repair,
        "personal groups materialized"
    );
    Ok(())
}

/// The root arm: `claims` → `('public', personal_group(agent_id))`.
///
/// Each batch is one transaction containing the row selection, the UPDATE
/// (which fires arm (d) and propagates to 18 more tables), and the cursor
/// advance. That grouping is what makes `kill -9` safe.
///
/// Returns `true` when `deadline` stopped the walk between batches (partial).
async fn backfill_claims(
    pool: &PgPool,
    batch_size: i64,
    deadline: Deadline,
    mode: LegacyOwner,
) -> anyhow::Result<Walk> {
    let mut cursor: Option<Uuid> = current_cursor(pool, "claims").await?;
    // SEEDED FROM THE PERSISTED COUNT, not from zero. `rows_done` is meant to
    // describe the BACKFILL, and re-initialising it on every process start made
    // a resume after `kill -9` overwrite the accumulated total with a smaller
    // number describing only the last run.
    let mut total: i64 = persisted_rows_done(pool, "claims").await?;

    // One pass per iteration: a pass that began from a cursor an EARLIER run
    // left behind (an aborted run, or a run under the other --legacy-owner)
    // never saw the rows below that cursor, so its residue is not proof of an
    // unresolvable author. It is rewound and walked again from the start, in
    // this run (review C2). Only a pass that began from the start can end in
    // `Walk::Residue`.
    'passes: loop {
        let from_start = cursor.is_none();
        loop {
            if deadline.expired() {
                tracing::warn!(
                    total,
                    "claims walk stopped by --max-runtime; cursor persisted"
                );
                return Ok(Walk::Partial);
            }
            let mut tx = pool.begin().await?;

            // FOR UPDATE SKIP LOCKED per the acceptance line. The `id >` cursor and
            // the ORDER BY make the walk total; SKIP LOCKED makes a second operator
            // divide the work rather than block on it.
            let rows = sqlx::query(&format!(
                "SELECT c.id, c.agent_id FROM claims c
              WHERE c.owner_group_id = $1
                AND ($2::uuid IS NULL OR c.id > $2)
                AND {}
              ORDER BY c.id
              LIMIT $3
              FOR UPDATE SKIP LOCKED",
                author_filter(mode, &claim_author_sql("c"))
            ))
            .bind(WORLD)
            .bind(cursor)
            .bind(batch_size)
            .fetch_all(&mut *tx)
            .await?;

            if rows.is_empty() {
                tx.rollback().await?;
                break;
            }

            let ids: Vec<Uuid> = rows.iter().map(|r| r.get::<Uuid, _>("id")).collect();
            let last = *ids.last().expect("non-empty batch");

            // Resolve the owner IN SQL, in the same statement as the write, so
            // there is no window in which the binary holds a mapping the database
            // disagrees with, and ONCE PER DISTINCT AUTHOR of the batch (the `map`
            // CTE), not once per row (OB6). A claim whose author resolves to no
            // group is LEFT ALONE rather than stamped to world or seed — `verify`
            // will then fail and name it, which is the fail-closed outcome. Phase 0
            // makes this set empty in the normal case.
            let n = sqlx::query(&claims_batch_update_sql(mode))
                .bind(&ids)
                .bind(WORLD)
                .execute(&mut *tx)
                .await?
                .rows_affected();

            total += n as i64;
            advance_cursor(&mut tx, "claims", Some(last), total).await?;
            tx.commit().await?;

            tracing::info!(batch = ids.len(), stamped = n, total, "claims batch");
            cursor = Some(last);
        }

        // ==================================================================
        // THE CURSOR IS RESET WHEN THE WALK LEFT WORK BEHIND. THIS IS NOT
        // BOOKKEEPING — WITHOUT IT A RE-RUN IS A SILENT NO-OP.
        //
        // The batch UPDATE above is guarded by `personal_group(agent_id) IS NOT
        // NULL`, so a claim whose author cannot be resolved is SKIPPED — while the
        // cursor advances to the last id SELECTED. `claims.agent_id` has no foreign
        // key to `agents` in this schema (see `materialize_personal_groups`, and
        // plan §9.1, which records that `routes/claims.rs` trusts a caller-supplied
        // `request.agent_id`), so dangling authors are EXPECTED in production and
        // phase 0 — which joins `agents` — cannot mint groups for them.
        //
        // Left alone, the second `run` would find nothing `> last_id`, break on
        // batch 1, and exit 1 again, with the acceptance line's "resumable" and
        // "every entity reaches complete" unreachable and no documented remedy.
        // Resetting `last_id` to NULL makes a re-run genuinely retry — which still
        // will not stamp an unresolvable author, but now fails LOUDLY and in the
        // same place every time rather than looking like a completed walk.
        //
        // Note this also corrects `verify`'s old comment "A4: the derivation is
        // total, because claims.agent_id is NOT NULL". NOT NULL does not imply
        // RESOLVABLE without a foreign key, and that is exactly the hole.
        // ==================================================================
        let left_behind = residual_for(pool, "claims", Some(mode)).await?;
        if left_behind > 0 {
            reset_cursor(pool, "claims").await?;
            if !from_start {
                tracing::info!(
                    residual = left_behind,
                    "claims walk began from a cursor an earlier run left and found world-owned \
                 rows below it; walking again from the start"
                );
                cursor = None;
                continue 'passes;
            }
            tracing::warn!(
                residual = left_behind,
                "claims walk finished with world-owned rows remaining (unresolvable author?); \
             last_id has been reset to NULL so a re-run retries from the start. \
             See docs/tenancy.md 'When the backfill leaves rows behind'."
            );
            finish_entity(pool, "claims", total).await?;
            return Ok(Walk::Residue(left_behind));
        }

        finish_entity(pool, "claims", total).await?;
        return Ok(Walk::Done);
    }
}

/// The claims arm's per-batch UPDATE: `$1` the batch's claim ids, `$2` the
/// world group. The owner is resolved once per distinct ORIGIN author of the
/// batch ([`claim_author_sql`]).
fn claims_batch_update_sql(mode: LegacyOwner) -> String {
    format!(
        "WITH batch AS MATERIALIZED (
            SELECT c.id, {author} AS agent_id FROM claims c
             WHERE c.id = ANY($1) AND c.owner_group_id = $2),
         map AS MATERIALIZED (
            SELECT a.agent_id, {gid} AS gid
              FROM (SELECT DISTINCT agent_id FROM batch) a)
         UPDATE claims c
            SET owner_group_id = m.gid, visibility = 'public'
           FROM batch b JOIN map m ON m.agent_id = b.agent_id
          WHERE c.id = b.id
            AND m.gid IS NOT NULL",
        author = claim_author_sql("c"),
        gid = owner_sql(mode, "a.agent_id")
    )
}

/// `recall_events` → the owner of its agent column.
///
/// **One of the five entities the plan assigns no derivation at all** (the
/// others are `frames`, `contexts`, `perspectives`, `communities`). The agent
/// column is NULLABLE — `recall_events.agent_id` is annotated by 062 as "keyed
/// on the QUERYING agent, not on a claim". A NULL row therefore has no
/// derivable owner and is left `('public', world)`: see `settle_remaining` for
/// why that is legal. `perspectives` used to be walked here too, on
/// `owner_agent_id`; it is an instance-wide registry and is not (module doc).
///
/// Batched and cursored like the claims arm (OB6: it used to be one unbounded
/// UPDATE per table), with the owner resolved once per distinct agent of the
/// batch. Returns `true` when `deadline` stopped it between batches.
async fn backfill_agent_keyed(
    pool: &PgPool,
    table: &str,
    agent_col: &str,
    batch_size: i64,
    deadline: Deadline,
    mode: LegacyOwner,
) -> anyhow::Result<Walk> {
    // `table` and `agent_col` are compile-time constants from this file, never
    // caller input, so the format! is not an injection surface.
    let filter = author_filter(mode, &format!("t.{agent_col}"));
    let select = format!(
        "SELECT t.id FROM {table} t
          WHERE t.owner_group_id = $1
            AND t.{agent_col} IS NOT NULL
            AND ($2::uuid IS NULL OR t.id > $2)
            AND {filter}
          ORDER BY t.id
          LIMIT $3
          FOR UPDATE SKIP LOCKED"
    );
    let update = format!(
        "WITH batch AS MATERIALIZED (
            SELECT t.id, t.{agent_col} AS agent_id FROM {table} t
             WHERE t.id = ANY($1) AND t.owner_group_id = $2),
         map AS MATERIALIZED (
            SELECT a.agent_id, {gid} AS gid
              FROM (SELECT DISTINCT agent_id FROM batch) a)
         UPDATE {table} t
            SET owner_group_id = m.gid, visibility = 'public'
           FROM batch b JOIN map m ON m.agent_id = b.agent_id
          WHERE t.id = b.id
            AND m.gid IS NOT NULL",
        gid = owner_sql(mode, "a.agent_id")
    );
    let mut cursor: Option<Uuid> = current_cursor(pool, table).await?;
    let mut total: i64 = persisted_rows_done(pool, table).await?;
    // Passes as in `backfill_claims` (review C2).
    'passes: loop {
        let from_start = cursor.is_none();
        loop {
            if deadline.expired() {
                tracing::warn!(
                    table,
                    total,
                    "walk stopped by --max-runtime; cursor persisted"
                );
                return Ok(Walk::Partial);
            }
            let mut tx = pool.begin().await?;
            let ids: Vec<Uuid> = sqlx::query_scalar(&select)
                .bind(WORLD)
                .bind(cursor)
                .bind(batch_size)
                .fetch_all(&mut *tx)
                .await?;
            let Some(&last) = ids.last() else {
                tx.rollback().await?;
                break;
            };
            let n = sqlx::query(&update)
                .bind(&ids)
                .bind(WORLD)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            total += n as i64;
            advance_cursor(&mut tx, table, Some(last), total).await?;
            tx.commit().await?;
            tracing::info!(table, batch = ids.len(), stamped = n, total, "batch");
            cursor = Some(last);
        }
        // As for claims: a row the walk could not stamp (its agent resolves to no
        // group) is left world-owned, so rewind the cursor and let a re-run retry.
        let left: i64 = sqlx::query_scalar(&format!(
        "SELECT count(*) FROM {table} t WHERE t.owner_group_id = $1 AND t.{agent_col} IS NOT NULL \
           AND {filter}"
    ))
        .bind(WORLD)
        .fetch_one(pool)
        .await?;
        if left > 0 {
            reset_cursor(pool, table).await?;
            if !from_start {
                cursor = None;
                continue 'passes;
            }
            finish_entity(pool, table, total).await?;
            return Ok(Walk::Residue(left));
        }
        finish_entity(pool, table, total).await?;
        return Ok(Walk::Done);
    }
}

// `transcribe_legacy_ownership` lived here until PR-22.
//
// It re-fired migration 071's `ownership_transcribe` trigger over every
// `ownership` row that predated the trigger, by writing `owner_id` back to
// itself, and it was what made `verify`'s two `ownership` checks clearable at
// all. Migration 084 retires the table, so the pass has nothing left to walk.
//
// THE ORDER MATTERS AND IT IS NOT INCIDENTAL. Retiring the transcription pass is
// only safe because transcription is complete, and 084's second pre-flight is
// what proves it: the migration refuses to drop the table while any non-public
// row lacks a `tenancy_transcription_log` entry. The gate moved from a binary an
// operator has to remember to run into the migration that does the destructive
// thing; it was not removed. `docs/deploy.md` records the same sequence from the
// operator's side.

/// Settle the entities this binary does not stamp directly.
///
/// Two groups, and they are legal for different reasons:
///
/// * **The 17 claim-derived tables and `edges`** are stamped by 070 arms (c)
///   and (d). Their residual should already be zero; this records the measured
///   count rather than asserting it.
/// * **`frames` and `contexts`** carry tenancy columns (migration 062) but no
///   author to derive an owner from, and every writer declares them
///   instance-wide, so they stay `('public', world)`.
/// * **`perspectives`** has an `owner_agent_id`, and **`communities`** a
///   projected group of its own, but every writer of either declares the row
///   instance-wide on purpose (module doc), so their world-owned rows are a
///   declaration, not residue, exactly as on `frames` and `contexts`.
///
/// That is legal, and the constraint that says so is narrow enough to be worth
/// naming: the "deferred strong CHECK `owner_group_id <> world`" is scoped to
/// **`claims`** (plan Q5: *"The unconditional CHECK (owner_group_id <> world)
/// on `claims`"*), and acceptance A4 counts `claims` only. 062's
/// `<table>_group_needs_real_group` forbids only `('group', world)` — a
/// world-owned row that is `visibility = 'public'` is explicitly permitted, and
/// that is exactly what these rows are. It also matches 070 arm (b), which
/// stamps `('public', world)` for an edge between two public endpoints.
/// Re-stamp every WORLD-OWNED edge that touches a non-public endpoint (the
/// rows `verify`'s edge checks fail on) to the meet of its endpoints, exactly
/// as 070 arm (d) computes it (migration 122 section 8's set-based form, same
/// CASE expressions and guards; every endpoint type 258's cascade reads from
/// its own row, [`MET_ENDPOINTS`]).
///
/// An edge that also names an endpoint which no longer exists is SKIPPED and
/// counted: an UPDATE that changes an edge's audience makes
/// `edges_validate_refs` check both ends (530), so writing one would abort the
/// statement and leave every other edge unsettled (as
/// [`REGISTRY_EDGE_DANGLING`]).
///
/// `apply` writes; otherwise the same rows are only counted, which is what
/// `verify` fails on and what a full dry run reports: the check and the repair
/// cannot read different endpoint types.
///
/// `arms` is which of the oracle's later arms are applied ([`OracleArms`]):
/// below 258 the oracle still meets a frame, context, perspective or
/// community as public (below 246, a paper), so this reads them as public too
/// rather than stamp a meet the database's own re-meets disagree with.
///
/// Arm (d) repairs such an edge only when a claim UPDATE touches one of its
/// endpoints. Under `--legacy-owner operator` every world-owned claim moves, so
/// every stale edge is recomputed on the way; under `platform` the platform
/// corpus never moves, so an edge between a platform-corpus claim and a
/// group-private endpoint stayed world-owned, and `run` / `verify` failed on it
/// with no command to fix it (review C4). Run in both modes: it touches only
/// rows `verify` fails on.
async fn settle_world_edges_with_private_endpoints(
    pool: &PgPool,
    arms: OracleArms,
    apply: bool,
) -> anyhow::Result<WorldEdgeTotals> {
    let tail = if apply {
        ", upd AS (
             UPDATE edges e
                SET owner_group_id    = m.g,
                    visibility        = m.v,
                    co_owner_group_id = m.co
               FROM m
              WHERE e.id = m.id
                AND m.refs_ok
                AND e.owner_group_id = $1
             RETURNING 1
         )
         SELECT (SELECT count(*) FROM upd),
                (SELECT count(*) FROM m WHERE NOT m.refs_ok)"
    } else {
        " SELECT count(*) FILTER (WHERE m.refs_ok),
                 count(*) FILTER (WHERE NOT m.refs_ok) FROM m"
    };
    let (restamped, dangling): (i64, i64) = sqlx::query_as(&format!(
        "WITH m AS MATERIALIZED (
             SELECT e2.id,
                    (public.validate_edge_reference(e2.source_id, e2.source_type)
                     AND public.validate_edge_reference(e2.target_id, e2.target_type)) AS refs_ok,
                    CASE WHEN s.v = 'public' AND t.v = 'public'
                              THEN '00000000-0000-0000-0000-000000000000'::uuid
                         WHEN s.v = 'public' THEN t.g
                         WHEN t.v = 'public' THEN s.g
                         ELSE s.g END AS g,
                    CASE WHEN s.v = 'public' AND t.v = 'public'
                              THEN 'public'::character varying(16)
                         ELSE 'group'::character varying(16) END AS v,
                    CASE WHEN s.v = 'group' AND t.v = 'group' AND s.g <> t.g
                              THEN t.g
                         ELSE NULL END AS co
               FROM edges e2
               {s_side}
               {t_side}
              WHERE e2.owner_group_id = $1
                AND (s.v <> 'public' OR t.v <> 'public')
         ){tail}",
        s_side = endpoint_side_sql("source", "s", arms),
        t_side = endpoint_side_sql("target", "t", arms),
    ))
    .bind(WORLD)
    .fetch_one(pool)
    .await?;
    Ok(WorldEdgeTotals {
        restamped,
        dangling,
    })
}

/// What [`settle_world_edges_with_private_endpoints`] did, or would do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WorldEdgeTotals {
    /// Re-stamped (or, counting, to re-stamp) to their endpoints' meet.
    restamped: i64,
    /// Skipped: an endpoint no longer exists.
    dangling: i64,
}

// =============================================================================
// registry edges (migration 258)
// =============================================================================

/// The four instance-wide registries as edge-endpoint types: (entity type,
/// table). Migration 258 meets each with its OWN row (`owner_group_id`,
/// `visibility`, migration 062) in `epigraph_node_tenancy` and in the claim
/// cascade; before it they counted as `('public', world)`.
const REGISTRY_ENDPOINTS: &[(&str, &str)] = &[
    ("frame", "frames"),
    ("context", "contexts"),
    ("perspective", "perspectives"),
    ("community", "communities"),
];

/// Every endpoint type the meet reads from its own row at head (the
/// `epigraph_node_tenancy` oracle and `epigraph_propagate_tenancy`): (entity
/// type, table, join-alias stem). Each is read as `(owner_group_id,
/// visibility)` except `agent`, read as `(scope_group_id, 'group')` for a
/// scoped group author node and as absent otherwise ([`endpoint_tenancy_cols`]).
/// Any other type (task, trace), and an unscoped agent, contributes
/// `('public', world)`.
const MET_ENDPOINTS: &[(&str, &str, &str)] = &[
    ("claim", "claims", "c"),
    ("evidence", "evidence", "e"),
    ("workflow", "workflows", "w"),
    // 246: a paper's row carries its ingest's tenancy.
    ("paper", "papers", "a"),
    ("frame", "frames", "f"),
    ("context", "contexts", "x"),
    ("perspective", "perspectives", "p"),
    ("community", "communities", "m"),
    // 405: a group author node carries its ingest's tenancy.
    ("agent", "agents", "g"),
    // 426: an experiment carries its hypothesis's tenancy, a result its
    // experiment's.
    ("experiment", "experiments", "q"),
    ("experiment_result", "experiment_results", "k"),
    // 472: an analysis carries the tenancy of the claims it concludes on.
    ("analysis", "analyses", "y"),
];

/// The `(group, visibility)` expressions of one [`MET_ENDPOINTS`] join alias,
/// as the oracle's arm for `ty` reads them. An `agent` row meets only when it
/// is scoped; an unscoped one yields NULLs, so the caller's COALESCE answers
/// `('public', world)`, as the oracle's fallback does.
fn endpoint_tenancy_cols(ty: &str, alias: &str) -> (String, String) {
    if ty == "agent" {
        (
            format!("{alias}.scope_group_id"),
            format!(
                "CASE WHEN {alias}.scope_group_id IS NOT NULL \
                 THEN 'group'::character varying(16) END"
            ),
        )
    } else {
        (
            format!("{alias}.owner_group_id"),
            format!("{alias}.visibility"),
        )
    }
}

/// Which of the oracle's later arms a database has, read from the catalog:
/// 246's `paper` arm, 258's four registry arms, 405's `agent` arm, 426's
/// `experiment` and `experiment_result` arms and 472's `analysis` arm. A type whose arm is absent is
/// met as `('public', world)`, as that database's oracle meets it (and, below
/// 246, `papers` has no tenancy columns to read; below 405, `agents` has no
/// `scope_group_id`; below 426, neither experiment table has tenancy columns;
/// below 472, `analyses` has none).
#[derive(Debug, Clone, Copy)]
struct OracleArms {
    /// 246's `paper` arm ([`paper_endpoints_met`]).
    papers: bool,
    /// 258's frame, context, perspective and community arms
    /// ([`registry_endpoints_met`]).
    registries: bool,
    /// 405's `agent` arm ([`agent_endpoints_met`]).
    agents: bool,
    /// 426's `experiment` and `experiment_result` arms
    /// ([`experiment_endpoints_met`]).
    experiments: bool,
    /// 472's `analysis` arm ([`analysis_endpoints_met`]).
    analyses: bool,
}

impl OracleArms {
    async fn of(pool: &PgPool) -> anyhow::Result<Self> {
        Ok(Self {
            papers: paper_endpoints_met(pool).await?,
            registries: registry_endpoints_met(pool).await?,
            agents: agent_endpoints_met(pool).await?,
            experiments: experiment_endpoints_met(pool).await?,
            analyses: analysis_endpoints_met(pool).await?,
        })
    }

    fn meets(self, ty: &str) -> bool {
        if REGISTRY_ENDPOINTS.iter().any(|(r, _)| *r == ty) {
            self.registries
        } else if ty == "paper" {
            self.papers
        } else if ty == "agent" {
            self.agents
        } else if ty == "experiment" || ty == "experiment_result" {
            self.experiments
        } else if ty == "analysis" {
            self.analyses
        } else {
            true
        }
    }
}

/// One side of edge alias `e2`, as 258's propagation reads it: a LEFT JOIN per
/// [`MET_ENDPOINTS`] type (aliases `<side letter><stem>`) and a `CROSS JOIN
/// LATERAL` named `side_alias` with that endpoint's `(g, v)`. A type whose
/// arm `arms` lacks (the [`REGISTRY_ENDPOINTS`] below 258, `paper` below 246,
/// `agent` below 405) is left out, so the endpoint counts as `('public', world)` as that
/// database's oracle meets it.
fn endpoint_side_sql(column: &str, side_alias: &str, arms: OracleArms) -> String {
    let met: Vec<&(&str, &str, &str)> = MET_ENDPOINTS
        .iter()
        .filter(|(ty, _, _)| arms.meets(ty))
        .collect();
    let joins: String = met
        .iter()
        .map(|(ty, table, stem)| {
            format!(
                " LEFT JOIN public.{table} {side_alias}{stem} \
                   ON e2.{column}_type = '{ty}' AND {side_alias}{stem}.id = e2.{column}_id"
            )
        })
        .collect();
    let cols: Vec<(String, String)> = met
        .iter()
        .map(|(ty, _, stem)| endpoint_tenancy_cols(ty, &format!("{side_alias}{stem}")))
        .collect();
    let col = |pick: fn(&(String, String)) -> &String| {
        cols.iter()
            .map(pick)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    };
    format!(
        "{joins} CROSS JOIN LATERAL (\
           SELECT COALESCE({g}, '00000000-0000-0000-0000-000000000000'::uuid) AS g, \
                  COALESCE({v}, 'public'::character varying(16)) AS v) {side_alias}",
        g = col(|c| &c.0),
        v = col(|c| &c.1),
    )
}

/// The label of an edge [`registry_edge_remeet`] cannot re-meet: its current
/// tuple names a group outside the meet, and the two together need three
/// groups, more than an edge can carry.
const REGISTRY_EDGE_HELD: &str = "held: needs three groups";

/// The label of an edge [`registry_edge_remeet`] skips because its other
/// endpoint no longer exists: `edges_validate_refs` checks both ends of an edge
/// whose audience changes, so writing it would abort the whole statement
/// (migration 175's header; 258 section 4 skips the same rows). Takes
/// precedence over [`REGISTRY_EDGE_HELD`].
const REGISTRY_EDGE_DANGLING: &str = "skipped: dangling endpoint";

/// The re-meet of every edge with a NON-PUBLIC frame, context, perspective or
/// community endpoint (migration 258 section 4's statement, read from the
/// endpoints' own rows rather than through `epigraph_node_tenancy`, which is
/// revoked from PUBLIC): `apply` writes it, otherwise it only counts. Returns
/// `(relationship, transition, count)` rows; a transition of
/// [`REGISTRY_EDGE_HELD`] or [`REGISTRY_EDGE_DANGLING`] is never written.
///
/// The rule is the cascade's meet (072, 120), never widening: an edge is
/// written only when the meet is `group`. One addition, which only a ONE-TIME
/// repair needs: an edge that is already group-private keeps every group it
/// requires. A legacy edge DECLARED `('group', G)` between a public claim and a
/// frame private to H met to `('group', H)` alone would hand G's edge to H's
/// members; it is met to `(H, co-owner G)` instead (readable only by a member
/// of both). When the meet and the current tuple need more than two groups the
/// edge is held and reported.
///
/// A registry row re-tenanted AFTER 258 does not re-meet its edges by itself
/// (there is no trigger on the four tables); this is the repair, and `verify`
/// fails while it has anything to write.
async fn registry_edge_remeet(
    pool: &PgPool,
    apply: bool,
) -> anyhow::Result<Vec<(String, String, i64)>> {
    // The registry endpoints are read from their own rows even below 258 (the
    // dry run measures what 258's section 4 will re-tenant); every other type
    // as the database's oracle meets it.
    let reg_arms = OracleArms {
        registries: true,
        ..OracleArms::of(pool).await?
    };
    let reg_edges = REGISTRY_ENDPOINTS
        .iter()
        .flat_map(|(ty, table)| {
            ["source", "target"].into_iter().map(move |side| {
                format!(
                    "SELECT x.id FROM public.edges x JOIN public.{table} r \
                       ON x.{side}_type = '{ty}' AND x.{side}_id = r.id \
                      WHERE r.visibility <> 'public'"
                )
            })
        })
        .collect::<Vec<_>>()
        .join(" UNION ");
    let sql = format!(
        "WITH reg_edges AS ({reg_edges}), \
         m AS ( \
           SELECT e2.id, e2.relationship, \
                  (public.validate_edge_reference(e2.source_id, e2.source_type) \
                   AND public.validate_edge_reference(e2.target_id, e2.target_type)) AS refs_ok, \
                  e2.owner_group_id AS old_g, e2.visibility AS old_v, \
                  e2.co_owner_group_id AS old_co, \
                  CASE WHEN s.v = 'public' AND t.v = 'public' \
                            THEN '00000000-0000-0000-0000-000000000000'::uuid \
                       WHEN s.v = 'public' THEN t.g \
                       WHEN t.v = 'public' THEN s.g \
                       ELSE s.g END AS g, \
                  CASE WHEN s.v = 'public' AND t.v = 'public' \
                            THEN 'public'::character varying(16) \
                       ELSE 'group'::character varying(16) END AS v, \
                  CASE WHEN s.v = 'group' AND t.v = 'group' AND s.g <> t.g \
                            THEN t.g ELSE NULL END AS co \
             FROM reg_edges k JOIN public.edges e2 ON e2.id = k.id \
             {s_side} {t_side} \
         ), \
         n AS ( \
           SELECT m.*, \
                  ARRAY(SELECT DISTINCT x FROM unnest(ARRAY[ \
                          m.co, \
                          CASE WHEN m.old_v = 'group' THEN m.old_g END, \
                          CASE WHEN m.old_v = 'group' THEN m.old_co END]) x \
                         WHERE x IS NOT NULL AND x <> m.g) AS others \
             FROM m WHERE m.v = 'group' \
         ), \
         d AS ( \
           SELECT n.id, n.relationship, n.g, n.v, n.others[1] AS co, \
                  cardinality(n.others) > 1 AS held, n.refs_ok, \
                  CASE WHEN n.old_v = 'public' THEN 'public to group' \
                       WHEN n.others[1] IS NOT NULL AND n.old_co IS NULL THEN 'group to co-owned' \
                       WHEN n.old_g IS DISTINCT FROM n.g THEN 'group to another group' \
                       ELSE 'co-owner changed' END AS transition \
             FROM n \
            WHERE (n.old_g, n.old_v, n.old_co) IS DISTINCT FROM (n.g, n.v, n.others[1]) \
         ) {tail}",
        s_side = endpoint_side_sql("source", "s", reg_arms),
        t_side = endpoint_side_sql("target", "t", reg_arms),
        tail = if apply {
            format!(
                ", upd AS ( \
                   UPDATE public.edges e \
                      SET owner_group_id = d.g, visibility = d.v, co_owner_group_id = d.co \
                     FROM d WHERE e.id = d.id AND NOT d.held AND d.refs_ok \
                   RETURNING d.relationship, d.transition) \
                 SELECT relationship, transition, count(*)::bigint FROM upd GROUP BY 1, 2 \
                 UNION ALL \
                 SELECT relationship, \
                        CASE WHEN NOT d.refs_ok THEN '{REGISTRY_EDGE_DANGLING}' \
                             ELSE '{REGISTRY_EDGE_HELD}' END, \
                        count(*)::bigint FROM d \
                  WHERE d.held OR NOT d.refs_ok GROUP BY 1, 2 \
                 ORDER BY 1, 2"
            )
        } else {
            format!(
                "SELECT relationship, \
                        CASE WHEN NOT refs_ok THEN '{REGISTRY_EDGE_DANGLING}' \
                             WHEN held THEN '{REGISTRY_EDGE_HELD}' ELSE transition END, \
                        count(*)::bigint \
                   FROM d GROUP BY 1, 2 ORDER BY 1, 2"
            )
        },
    );
    Ok(sqlx::query_as(&sql).fetch_all(pool).await?)
}

/// Whether migration 246 is applied: `epigraph_node_tenancy` meets a `paper`
/// endpoint with its own row. Read from the catalog (the oracle's body), as
/// [`registry_endpoints_met`]; a later re-statement of the oracle keeps the arm.
async fn paper_endpoints_met(pool: &PgPool) -> anyhow::Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_proc p \
                         WHERE p.oid = to_regprocedure('public.epigraph_node_tenancy(uuid, text)') \
                           AND p.prosrc LIKE '%p_type = ''paper''%')",
    )
    .fetch_one(pool)
    .await?)
}

/// Whether migration 258 is applied: `epigraph_node_tenancy` meets a `frame`
/// endpoint with its own row. Read from the catalog (the oracle's body), not
/// from `_sqlx_migrations` (see the 086 gate); a later re-statement of the
/// oracle keeps the arm.
async fn registry_endpoints_met(pool: &PgPool) -> anyhow::Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_proc p \
                         WHERE p.oid = to_regprocedure('public.epigraph_node_tenancy(uuid, text)') \
                           AND p.prosrc LIKE '%p_type = ''frame''%')",
    )
    .fetch_one(pool)
    .await?)
}

/// Whether migration 405 is applied: `epigraph_node_tenancy` meets an `agent`
/// endpoint with its own row (a scoped group author node's
/// `scope_group_id`). Read from the catalog (the oracle's body), as
/// [`registry_endpoints_met`]; below 405 `agents` has no `scope_group_id`
/// column to read.
async fn agent_endpoints_met(pool: &PgPool) -> anyhow::Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_proc p \
                         WHERE p.oid = to_regprocedure('public.epigraph_node_tenancy(uuid, text)') \
                           AND p.prosrc LIKE '%p_type = ''agent''%')",
    )
    .fetch_one(pool)
    .await?)
}

/// Whether migration 426 is applied: `epigraph_node_tenancy` meets an
/// `experiment` (and an `experiment_result`) endpoint with its own row. Read
/// from the catalog (the oracle's body), as [`registry_endpoints_met`]; below
/// 426 neither table has tenancy columns to read.
async fn experiment_endpoints_met(pool: &PgPool) -> anyhow::Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_proc p \
                         WHERE p.oid = to_regprocedure('public.epigraph_node_tenancy(uuid, text)') \
                           AND p.prosrc LIKE '%p_type = ''experiment''%')",
    )
    .fetch_one(pool)
    .await?)
}

/// Whether migration 472 is applied: `epigraph_node_tenancy` meets an
/// `analysis` endpoint with its own row. Read from the catalog (the oracle's
/// body), as [`registry_endpoints_met`]; below 472 `analyses` has no tenancy
/// columns to read.
async fn analysis_endpoints_met(pool: &PgPool) -> anyhow::Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_proc p \
                         WHERE p.oid = to_regprocedure('public.epigraph_node_tenancy(uuid, text)') \
                           AND p.prosrc LIKE '%p_type = ''analysis''%')",
    )
    .fetch_one(pool)
    .await?)
}

/// The totals of [`registry_edge_remeet`]'s rows.
#[derive(Debug, Default, PartialEq, Eq)]
struct RegistryEdgeTotals {
    /// Re-met (or, counting, to re-meet).
    remet: i64,
    /// Held: the meet and the current tuple need three groups.
    held: i64,
    /// Skipped: an endpoint no longer exists.
    dangling: i64,
}

fn registry_edge_totals(rows: &[(String, String, i64)]) -> RegistryEdgeTotals {
    rows.iter()
        .fold(RegistryEdgeTotals::default(), |mut acc, (_, t, c)| {
            match t.as_str() {
                REGISTRY_EDGE_HELD => acc.held += c,
                REGISTRY_EDGE_DANGLING => acc.dangling += c,
                _ => acc.remet += c,
            }
            acc
        })
}

/// `run --entity registry-edges` (and the same step of a full run): re-meet,
/// or with `dry_run` count, every edge [`registry_edge_remeet`] covers, and
/// print one line per relationship and transition.
///
/// Below migration 258 ([`registry_endpoints_met`]) the WRITE is refused when
/// the arm was asked for by name (`explicit`) and skipped with a note in a full
/// run: the database's own re-meets (206's and 215's publicize, the claim
/// cascade) still meet a registry row as public there and would undo it, and
/// 258's section 4 performs the same re-meet when it applies. The dry run is
/// allowed: it reads the endpoint rows directly, so below 258 it measures what
/// section 4 will re-tenant (the pre-migration count).
async fn remeet_registry_edges(pool: &PgPool, dry_run: bool, explicit: bool) -> anyhow::Result<()> {
    let met = registry_endpoints_met(pool).await?;
    if !met && !dry_run {
        if explicit {
            anyhow::bail!(
                "registry-edges: migration 258 (which meets a frame, context, perspective or \
                 community endpoint with its own row) has not been applied; apply it first (its \
                 section 4 performs this re-meet). `--dry-run` measures what it will re-tenant."
            );
        }
        println!(
            "run: NOTE: skipping registry-edges: migration 258 has not been applied (its section \
             4 performs this re-meet when it applies)."
        );
        return Ok(());
    }
    let rows = registry_edge_remeet(pool, !dry_run).await?;
    let RegistryEdgeTotals {
        remet: n,
        held,
        dangling,
    } = registry_edge_totals(&rows);
    let verb = if dry_run { "would re-meet" } else { "re-met" };
    println!(
        "{}registry-edges: {verb} {n} edge(s) with a non-public frame, context, perspective or \
         community endpoint; {held} held (their meet and current tuple need three groups); \
         {dangling} skipped with a dangling endpoint.{}",
        if dry_run { "dry-run: " } else { "run: " },
        if met {
            ""
        } else {
            " (Migration 258 is not applied: this is what its section 4 will re-tenant.)"
        }
    );
    for (relationship, transition, count) in &rows {
        println!("  {relationship}\t{transition}\t{count}");
    }
    Ok(())
}

async fn settle_remaining(pool: &PgPool, mode: LegacyOwner) -> anyhow::Result<()> {
    let arms = OracleArms::of(pool).await?;
    let WorldEdgeTotals {
        restamped,
        dangling,
    } = settle_world_edges_with_private_endpoints(pool, arms, true).await?;
    println!(
        "run: edges: re-stamped {restamped} world-owned edge(s) onto a non-public endpoint to \
         their endpoints' meet; {dangling} skipped with a missing endpoint."
    );
    for t in CLAIM_DERIVED
        .iter()
        .chain(std::iter::once(&"edges"))
        .chain(INSTANCE_WIDE_REGISTRIES.iter())
    {
        if let Some(version) = late_table_absent(pool, t).await? {
            tracing::info!(
                table = t,
                migration = version,
                "skipped: the migration that creates this table has not been applied"
            );
            continue;
        }
        let n = residual_for(pool, t, Some(mode)).await?;
        // `rows_done` means ROWS DECLARED, not table size. An earlier revision
        // stored `count(*)`, so an operator reading this table to judge
        // progress saw the table's size on all 20 of these entities.
        let total: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {t}"))
            .fetch_one(pool)
            .await?;
        let done = total - n;
        if n > 0 && *t != "edges" && !INSTANCE_WIDE_REGISTRIES.contains(t) {
            tracing::warn!(
                table = t,
                residual = n,
                "claim-derived table still has world-owned rows after propagation"
            );
        }
        finish_entity(pool, t, done).await?;
    }
    Ok(())
}

// =============================================================================
// progress bookkeeping
// =============================================================================

async fn current_cursor(pool: &PgPool, entity: &str) -> anyhow::Result<Option<Uuid>> {
    Ok(
        sqlx::query_scalar("SELECT last_id FROM tenancy_backfill_progress WHERE entity = $1")
            .bind(entity)
            .fetch_optional(pool)
            .await?
            .flatten(),
    )
}

/// The `rows_done` already recorded for an entity, so a resumed walk continues
/// the count instead of restarting it.
async fn persisted_rows_done(pool: &PgPool, entity: &str) -> anyhow::Result<i64> {
    Ok(sqlx::query_scalar::<_, i64>(
        "SELECT rows_done FROM tenancy_backfill_progress WHERE entity = $1",
    )
    .bind(entity)
    .fetch_optional(pool)
    .await?
    .unwrap_or(0))
}

/// Rewind an entity's cursor so the next `run` re-walks it from the start.
async fn reset_cursor(pool: &PgPool, entity: &str) -> anyhow::Result<()> {
    sqlx::query(
        "UPDATE tenancy_backfill_progress SET last_id = NULL, updated_at = now()
          WHERE entity = $1",
    )
    .bind(entity)
    .execute(pool)
    .await?;
    Ok(())
}

/// Advance the cursor **inside the caller's transaction**. Taking `&mut
/// Transaction` rather than `&PgPool` is the whole point: a cursor committed
/// separately from its batch is a cursor that can describe work that did not
/// happen.
async fn advance_cursor(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    entity: &str,
    last_id: Option<Uuid>,
    rows_done: i64,
) -> anyhow::Result<()> {
    sqlx::query(
        "UPDATE tenancy_backfill_progress
            SET last_id = $2, rows_done = $3, updated_at = now()
          WHERE entity = $1",
    )
    .bind(entity)
    .bind(last_id)
    .bind(rows_done)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Mark an entity complete. The flag is OBSERVABILITY ONLY — `verify` never
/// reads it (062: "a boolean `complete` flag is hand-flippable by an on-call
/// trying to unblock a deploy at 2 a.m.").
///
/// Deliberately an UPDATE, never an upsert: `tenancy_migration_shape.rs` asserts
/// this table has EXACTLY `TIER_A.len()` rows, one per tier-A table. Inserting a
/// row here would fail that test.
async fn finish_entity(pool: &PgPool, entity: &str, rows_done: i64) -> anyhow::Result<()> {
    let n = sqlx::query(
        "UPDATE tenancy_backfill_progress
            SET rows_done = $2, complete = true, updated_at = now()
          WHERE entity = $1",
    )
    .bind(entity)
    .bind(rows_done)
    .execute(pool)
    .await?
    .rows_affected();
    if n == 0 {
        anyhow::bail!(
            "tenancy_backfill_progress has no row for entity '{entity}'. Migration 062 \
             seeds one per tier-A table; this binary must not create one."
        );
    }
    Ok(())
}

// =============================================================================
// verify
// =============================================================================

/// The five `SECURITY DEFINER` bodies migration 070 installs, whose owner must
/// satisfy `epigraph_definer_bypass()`.
///
/// It was six until PR-22: 071's `epigraph_ownership_transcribe` is dropped by
/// migration 084 with the table it wrote through.
///
/// Migration 086's read helper is subject to the same check but lives in
/// [`DEFERRED_DEFINER_FUNCTIONS`]; [`applicable_definer_functions`] joins the
/// two. The rest of this comment explains why it is checked here at all, and
/// why it is not checked unconditionally.
///
/// # Why 086's function is checked by THIS gate and not by a new one (PR-24)
///
/// `epigraph_claim_tenancy_by_ids` is what `epigraph-db`'s
/// `ClaimRepository::hidden_claim_ids` **and `EventRepository::list` (both
/// arms)** read `claims` through — the stake is TWO repo functions, not one,
/// and the wider set is what an operator needs when deciding how load-bearing a
/// skipped or failing entry is. Between them they back five read surfaces: the
/// in-process half of `GET /api/v1/events` and the webhook fan-out (both
/// through `hidden_claim_ids`), and the persisted half of `GET /api/v1/events`,
/// `GET /api/v1/graph/snapshot/:version` and all of MCP `list_events` (through
/// `EventRepository::list`). Only the first two have a Rust-side backstop; the
/// other three are filtered in SQL by this function alone — and that filter
/// classifies `claims` rows only, so a payload naming a row in another tenanted
/// table is not classified at all
/// (`F-PR25-event-suppression-is-claims-keyed-only`). Read the three as a
/// statement about AUTHORITY, not COVERAGE. It reaches `claims` only because
/// `claims_tenancy`'s
/// `OR (SELECT public.epigraph_definer_bypass())` disjunct admits a frame whose
/// `current_user` is a member of `epigraph_maintenance`. If the guarded
/// `ALTER FUNCTION ... OWNER TO` in 086 silently no-ops — which is exactly what
/// 060's `RAISE NOTICE`-only role creation makes possible — the function returns
/// FEWER rows with no error, and the suppression control it backs degrades to
/// reporting nothing hidden. That is the same silent failure mode this check
/// exists for, on a READ path rather than a write one, so it takes the same
/// instrument rather than a second one.
///
/// The predicate is unchanged and is inherited deliberately:
/// `pg_has_role(owner, 'epigraph_maintenance', 'MEMBER')`, not string equality —
/// see the comment inside [`verify_definer_ownership`]. This entry therefore
/// also passes on a superuser-owned body, which is correct, because such a body
/// satisfies `epigraph_definer_bypass()` too.
///
/// It is NOT added to `tenancy_triggers.rs::propagation_function_is_owned_by_the_maintenance_role`
/// or to `schema_contract.rs::the_five_session_functions_exist`: the first is
/// scoped to the tenancy STAMPING TRIGGER BODIES and the second to 067's five
/// session functions, and widening either past its own scope would make its doc
/// comment false.
///
/// The first scope is 070's five (from 089 to 354 it was those plus 089's
/// fragment stamp, which 354 dropped with the harvester tables).
/// `epigraph_claim_tenancy_by_ids` still does not belong
/// there: it is a READ helper backing a suppression control, not a body any
/// trigger fires, so it would widen that test from "trigger bodies" to
/// "definer bodies" and leave it asserting a different claim than its name and
/// its own comment make.
///
/// # ⚠ WHY THE 086 ENTRY IS DEFERRED AND THE OTHER SIX ARE NOT
///
/// `verify`'s exit code is the plan's **week-11c** pre-flight, and §9.2 runs it
/// *before* applying 070/071/072 — 077/078/079 come at 11d and 086 later still.
/// So at the moment this binary is meant to run, a legitimately-sequenced
/// database has **not** applied 086, and an unconditional entry would report
/// `does not exist` and block a working deploy. That is exactly the failure this
/// check's own predicate comment refuses to commit for the string-equality case,
/// and it would be worse here, because the documented remedy would be "apply a
/// migration you are not supposed to have applied yet".
///
/// So the 086 entry is skipped **only while the FUNCTION ITSELF is absent from
/// `pg_proc`**, by [`applicable_definer_functions`]. The five from 070 keep
/// their unconditional semantics: that IS a migration 11c applies, so a missing
/// one there is a real finding.
///
/// ## The gate reads `pg_proc`, NOT `_sqlx_migrations` (PR-24 land phase)
///
/// The first draft of this gate asked `_sqlx_migrations` whether version 86 was
/// recorded applied. That is bookkeeping, and bookkeeping and objects drift
/// apart in BOTH directions: `migrations/README.md` documents version-recorded/
/// object-gone for 013, and object-present/row-gone is just as reachable —
/// deleting the version row is the documented way to clear a checksum mismatch,
/// and a dump/restore or a baselined database can carry the function with no row
/// at all. On that database the bookkeeping gate would have SKIPPED the only
/// catalog check for a silently no-opped `OWNER TO` and still exited 0, i.e. a
/// green pre-flight over a possibly app-owned definer frame.
///
/// Gating on the object is strictly stronger and costs nothing operationally:
/// at step 11c the function legitimately does not exist yet, so the skip still
/// fires exactly where it was designed to. The version in the tuple names the
/// migration in the NOTE an operator reads, and turns that NOTE into a FAIL when
/// `_sqlx_migrations` records it as applied: the function is then gone, not yet
/// to come.
const DEFINER_FUNCTIONS: &[&str] = &[
    "epigraph_claims_require_tenancy",
    // Last redefined by migration 219 (the `workflow` arm; CREATE OR REPLACE
    // keeps the owner, and 219 re-sets it regardless).
    "epigraph_node_tenancy",
    // Last redefined by migration 120 (writer-owned edges: CREATE OR REPLACE,
    // re-owned in its section 9). Kept HERE, unconditional, rather than moved
    // to `DEFERRED_DEFINER_FUNCTIONS` at 120: both exist since 070, and an
    // absent deferred entry is skipped where its migration is not recorded, so
    // moving them would turn "a missing 070 body is a finding" into "skipped".
    "epigraph_edges_tenancy",
    "epigraph_inherit_tenancy_stmt",
    // Last redefined by migration 219 (168's body, itself 122's set-based
    // edges meet plus one IF, with a `workflows` join per endpoint); see the
    // note above.
    "epigraph_propagate_tenancy",
    // `epigraph_ownership_transcribe` (071) was the sixth entry until PR-22.
    // Migration 084 drops the function with the table it wrote through, so an
    // unconditional entry would report `does not exist` on every database at
    // head and block a working deploy.
];

/// Definer bodies installed by a migration LATER than the ones 11c applies, as
/// `(function name, the migration version that installs it)`.
///
/// The version is NOT the gate — [`applicable_definer_functions`] gates on the
/// function's presence in `pg_proc`. It is carried so the skip NOTE can name the
/// migration an operator has to apply, and so an absent function whose migration
/// is recorded as applied fails instead. See [`DEFINER_FUNCTIONS`]' last section.
/// `epigraph_is_instance_admin` (83) is deferred for the same reason as 086's
/// entry and carries the same stake in a different direction. Its `ALTER
/// FUNCTION ... OWNER TO epigraph_maintenance` is inside 083's guarded `DO`
/// block, so on a cluster where 060 could only `RAISE NOTICE` the ownership
/// silently stays with the migration runner. The body still reaches
/// `instance_admins` — through the runner's superuser bypass rather than through
/// `epigraph_definer_bypass()` — so it FAILS SAFE but with more authority than
/// intended, and nothing in `_sqlx_migrations` records the difference. This gate
/// is the only instrument that reports it.
///
/// `epigraph_inherit_fragment_tenancy_stmt` (89) was deferred here for the
/// structural reason until migration 354 dropped it with the harvester tables.
///
/// # ⚠ `epigraph_group_roster_admits_principal` (92) — THE FOURTH DIRECTION
///
/// Deferred for the same structural reason as 083/086: 092 is later than
/// every migration step 11c applies, so an unconditional entry would report
/// `does not exist` and fail a correctly sequenced deploy.
///
/// **Its failure direction is the one none of the other entries has, and it is
/// why this entry is not optional.** 070's five lose a WRITE, 071's lost a LEAK,
/// 086's degrades a READ CONTROL, 089's loses COVERAGE — all of them fail
/// closed-ish, because their bodies ask `EXISTS` and an RLS-filtered read
/// answers "no". This body's first disjunct asks `NOT EXISTS (any roster row for
/// this group)`, so an RLS-filtered read answers **yes** and the predicate
/// ADMITS. An app-owned or runner-owned body therefore does not degrade the
/// narrowing migration 092 installs — it SILENTLY REVERTS it to migration 077's
/// unbounded arm, with no error, no catalog symptom and a green test suite.
///
/// The predicate this gate applies —
/// `pg_has_role(owner, 'epigraph_maintenance', 'MEMBER')` — is exactly the
/// condition `epigraph_definer_bypass()` itself tests, so this entry checks the
/// thing the correctness of 092 rests on rather than a proxy for it. The CI half
/// is `schema_contract.rs::migration_092_roster_definer_is_revoked_from_public`,
/// which pins `proowner` by string equality; this half is what an operator gets
/// on a cluster whose catalog CI never sees.
///
const DEFERRED_DEFINER_FUNCTIONS: &[(&str, i64)] = &[
    ("epigraph_claim_tenancy_by_ids", 86),
    ("epigraph_is_instance_admin", 83),
    ("epigraph_group_roster_admits_principal", 92),
    // 074, the two generic BEFORE INSERT stamps. Under a non-member owner the
    // derived one reads `claims` through the row policies: a parent the owner
    // cannot see is "not found", so the insert is refused TEN04 (loud), as a
    // write onto a nonexistent claim would be. The root one reads no table; it
    // is checked because it is a definer the re-own names.
    ("epigraph_derived_require_tenancy", 74),
    ("epigraph_root_require_tenancy", 74),
    // 077 (re-owned by 092 too), the creator arm of the group policies. Under a
    // non-member owner its `groups` read is policy-filtered, so a group that
    // policy hides answers false (closed): its creator cannot seat the first
    // member.
    ("epigraph_is_group_creator", 77),
    // 077 (re-owned by 105 too), the first-write provisioning of an agent's
    // personal group. Under a non-member owner its reads and INSERTs run under
    // the row policies, so a first write errors instead of seating the agent
    // (loud).
    ("epigraph_ensure_personal_group", 77),
    // 077, the agent row of an OAuth principal. Under a non-member owner its
    // `agents` upsert is policy-checked, so a principal's first login errors
    // (loud).
    ("epigraph_provision_oauth_agent", 77),
    // 106, the community roster verbs. Both decide from `group_memberships`
    // rows the caller cannot see. Under a non-member owner that roster is
    // policy-filtered, so "is the owner a removed member" and "is there another
    // admin" are answered from a partial roster (106's own ownership note):
    // a wrong decision and not only an error, so it must not go unchecked.
    ("epigraph_community_add_member", 106),
    ("epigraph_community_remove_member", 106),
    // 107, operator-scoped ownership. Deferred for the same structural reason
    // as 092. All fail CLOSED under a non-member owner: the two reads
    // (`epigraph_operator_actor`, `epigraph_operator_of_author`) read no link
    // (operated agents silently author into their own group again, and
    // operators silently own nothing) and the two link functions are refused
    // by the tenancy policies — so the stake is a feature silently OFF, which
    // is exactly what a green pre-flight must not hide.
    ("epigraph_operator_actor", 107),
    ("epigraph_operator_of_author", 107),
    ("epigraph_operates_agents", 107),
    ("epigraph_link_operator", 107),
    ("epigraph_link_retired_agent", 107),
    // 111, the audited admin claim write (batch H-b, D2). Deferred for the
    // same structural reason. Under a non-member, NON-bypassing owner it fails
    // CLOSED — its UPDATE of the FORCEd `claims` is RLS-filtered and it raises
    // "not found" — so the stake is the admin path silently OFF.
    ("epigraph_admin_patch_claim", 111),
    // 498, the scope-gated signature revocation. Deferred for 111's reason and
    // fails CLOSED the same way: under a non-bypassing owner its writes are
    // refused by the tenancy policies, so the stake is revocation silently OFF.
    ("epigraph_revoke_claim_signature", 498),
    // 112, the admin audit row for a write that needs no definer of its own
    // (batch H-b review, the workflow admin arm). Under a non-bypassing owner it
    // fails CLOSED: `security_events_append` refuses the row and the admin
    // write rolls back with it.
    ("epigraph_admin_audit_write", 112),
    // 114, writer-owned derived rows. All fail CLOSED under a non-member owner:
    // `epigraph_writer_group` reads no operator link and no personal group
    // (the attach trigger then leaves the row to 074 and 077 refuses it, as
    // before 114), and the aggregate definers' `claims` / `claim_frames` /
    // `security_events` writes are refused by the tenancy policies. The stake is
    // a non-owner's attachment silently refused again, which a green pre-flight
    // must not hide.
    ("epigraph_writer_group", 114),
    ("epigraph_foreign_aggregate_target", 114),
    ("epigraph_foreign_aggregate_audit", 114),
    ("epigraph_foreign_claim_frame", 114),
    ("epigraph_foreign_belief_cache", 114),
    ("epigraph_foreign_claim_classification", 114),
    ("epigraph_foreign_belief_clear", 114),
    // The attach lock returns (and locks) a PUBLIC claim only: under a
    // non-member owner its RLS read finds nothing and the attach falls back to
    // 074 and 077's refusal. The dedup move's `mass_functions` UPDATE and the
    // legacy re-own's UPDATE are refused by the tenancy policies the same way.
    ("epigraph_lock_public_claim_for_attach", 114),
    ("epigraph_dedup_move_bbas", 114),
    ("epigraph_reown_legacy_writer_bbas", 114),
    // 168 (ruling R-3), the claim owner's challenge-resolution definer, kept
    // beside the 114 machinery 168 reuses. Fails CLOSED under a non-member
    // owner: its `challenges` read is filtered by 168's claim-readable policy
    // and its UPDATE by 077's WITH CHECK (the outsider's row is not the
    // owner's), so every resolution is refused "not found" or 42501 (loud).
    ("epigraph_resolve_challenge", 168),
    // 471 (backlog 915dc064): the resolution claims. Under a non-member owner
    // `_begin` finds no hidden earlier resolution and `_record`'s INSERT is
    // refused by the table's WITH CHECK, so every resolution errors with
    // nothing written (loud); `_statuses` reads public resolutions only; and
    // the trigger bodies miss a private resolution, so a claim that narrows
    // would leave a resolution of it public, and a seal would leave its words
    // (silent, the reason to check).
    ("epigraph_resolution_home", 471),
    ("epigraph_resolution_readable", 471),
    ("epigraph_resolution_subject", 471),
    ("epigraph_resolution_answer", 471),
    ("epigraph_resolution_statuses", 471),
    ("epigraph_resolution_lineage", 471),
    ("epigraph_resolution_lock", 471),
    ("epigraph_resolution_lock_challenge", 471),
    ("epigraph_resolution_begin", 471),
    ("epigraph_resolution_project", 471),
    ("epigraph_resolution_record", 471),
    ("epigraph_resolution_challenge_withdrawn", 471),
    ("epigraph_resolution_tenancy", 471),
    ("epigraph_claim_resolutions_follow", 471),
    ("epigraph_claim_resolution_width_guard", 471),
    ("epigraph_claim_resolution_not_retired", 471),
    ("epigraph_resolution_scrub", 471),
    // 184 (ruling R-79), the audited BBA retraction. Fails CLOSED under a
    // non-member owner: its `security_events` audit INSERT and its UPDATE of
    // another group's row are refused by the tenancy policies, and the retract
    // guard trigger refuses the column write outside a maintenance frame, so
    // every retraction errors with nothing written (loud).
    ("epigraph_retract_mass_function", 184),
    // 184 (ruling R-103), the audited BBA un-retraction, the twin of the
    // retraction above. Fails CLOSED under a non-member owner the same way:
    // its audit INSERT and its UPDATE of another group's row are refused by
    // the tenancy policies, and the clear guard admits the clear only in a
    // maintenance-role frame, so every un-retraction errors with nothing
    // written (loud).
    ("epigraph_unretract_mass_function", 184),
    // 193 (backlog 0dc20fad), the definer-rights compound test of the
    // cached-belief owner lookup. Fails OPEN under a non-member owner: its
    // reads of the FORCEd `claims` and `edges` are then row-security filtered
    // exactly as the caller's would be, so a compound whose decomposition the
    // caller cannot see reads as "not a compound" and the per-request refresh
    // refolds or vacates its cache, which is the defect the function closes.
    // The stake that makes the owner a control here.
    ("epigraph_claim_is_compound", 193),
    // 199 (backlog 48421526), the prompt snapshot an agent ran at a claim's
    // `created_at`, behind 161's prompt-history gate, for the claim read's
    // `authored_by` block. Its only table is the FORCEd
    // `agent_prompt_snapshots`, whose read policy admits only
    // `epigraph_definer_bypass()`: under a non-member owner it sees no row and
    // answers "no snapshot" to every caller, admitted or not (quiet, the stake
    // that makes the owner a control here).
    ("epigraph_agent_prompt_snapshot_at", 199),
    // 199, the human an agent was bound to at an instant, for the claim
    // read's `authored_by.human` and each ingester's human. Its link read is
    // of the FORCEd `operator_links` (definer-only read policy) and its
    // retirement read of `security_events`: under a non-member owner it sees
    // no link and no audit row and answers from the allowance arm alone, so
    // every linked agent's claims name no human (quiet, the stake that makes
    // the owner a control here).
    ("epigraph_operator_bound_at", 199),
    // 200, the anchored passkey path's reader of an enrollment's act and its
    // confirming passkey. Fails SILENTLY under a non-member owner: its reads of
    // the FORCEd `passkey_enrollments`, `pending_admin_acts` and
    // `person_authenticators` then admit no row, so every anchored enrollment
    // falls back to the attested ceremony without an error.
    ("epigraph_enrollment_anchor", 200),
    // 200's act-confirmer insert guard fails LOUD under a non-member owner (it
    // reads no confirming passkey and refuses every act enrollment, ELV04);
    // its anchored-revoke cascade fails SILENTLY (it finds no dependant, so a
    // revoked anchor leaves the passkeys it anchored live).
    ("epigraph_person_authenticators_guard_act_confirmer", 200),
    ("epigraph_person_authenticators_revoke_anchored", 200),
    // 200's compromised revoke (`revoke-passkey --compromised`) fails LOUD
    // under a non-member owner: it reads no passkey and refuses (ELV04).
    // 200 also re-states 124's `epigraph_person_authenticators_audit` (the
    // revoke's `mode`), which stays registered at 124.
    ("epigraph_revoke_passkey_compromised", 200),
    // 202 (workflow writes as the caller), whether a workflow lineage name has
    // rows the session cannot read. Fails OPEN under a non-member owner: its
    // read of the FORCEd `workflows` is then row-security filtered exactly as
    // the caller's would be, so a hidden generation reads as absent and a
    // non-member mints the next generation of a lineage it cannot read (the
    // takeover the function closes). The owner is load-bearing.
    ("epigraph_workflow_name_has_hidden_rows", 202),
    // 206, claim visibility controls. The two READS fail CLOSED and SILENTLY
    // under a non-member owner. `epigraph_writable_teams` reads `groups`
    // through 077's `groups_tenancy`, which on the stamped application
    // connection it is called on (346: it answers only for the session
    // principal, the principal's operated agent, or a maintenance session)
    // admits no team row, so it answers "no team": every write that names
    // no visibility lands private instead of in the author's team, and every
    // explicit team write is refused. `epigraph_default_group` reads only
    // `agents` (readable to every role) and 149's `epigraph_human_of`, so its
    // answer does not change; it is registered so the pre-flight still sees
    // an owner the migration's guarded `OWNER TO` failed to set.
    ("epigraph_writable_teams", 206),
    ("epigraph_default_group", 206),
    // 234, an operated agent reads the teams its live human reads (the read
    // counterpart of D-V3). It reads `groups` exactly as
    // `epigraph_writable_teams` does, so under a non-member owner it fails
    // CLOSED and SILENTLY the same way: no team is added to an operated
    // agent's read set. The owner is load-bearing.
    ("epigraph_readable_teams", 234),
    // 236, the unbound live-membership read (235's body, moved out of
    // `epigraph_live_memberships`, which now answers for the session principal
    // only and reads through this). It reads `group_memberships` and `groups`
    // (FORCEd) for an agent that need not be the stamped principal: under a
    // non-member owner both reads are filtered, so every viewer resolves to
    // public-only and the two team lists answer "no team" (loud for reads,
    // silent for defaults, fail-closed). The owner is load-bearing.
    ("epigraph_live_memberships_unbound", 236),
    // 267, whether a BBA (any writer's) is keyed on an edge's slot, asked by
    // the edge-withdraw path for the edge's writer. Its reads of the FORCEd
    // `mass_functions` and `edges` are row-security filtered under a
    // non-member owner, so it fails CLOSED and SILENTLY: an edge whose only
    // BBAs are other writers' rows on claims the caller cannot read records
    // no `edge_retract` deferral, and those BBAs outlive the edge until the
    // legacy sweep finds them. The owner is load-bearing.
    ("epigraph_edge_bbas_keyed", 267),
    // 206's default-team write changes only the principal's own `agents` row
    // and writes a principal-attributed audit row, both of which 077 admits
    // for any owner, and its authority check goes through the read above, so a
    // non-member owner changes nothing here unless that read is mis-owned too
    // (then every non-NULL default is refused VIS02, loud).
    ("epigraph_set_default_group", 206),
    // 206's publicize fails LOUD whenever re-meeting an incident edge changes
    // its `owner_group_id`: 115's `edges_owner_immutable` refuses that outside
    // a privileged frame (42501, the whole call rolls back).
    // It fails SILENTLY for an incident edge outside the caller's writable
    // groups: 117's restrictive `edges_update_owner` filters that row out, so
    // the claim goes public and the edge stays group-only.
    // 215 re-states it (and the share below) and adds, under the same owner:
    // the re-meet of edges on the moved claims' evidence (as above, LOUD or
    // SILENT); a harvester source tenancy change (until 354 dropped those
    // tables); and the deletes of the moved claims' `ds_combined_beliefs` and
    // `ds_bayesian_divergence` rows, which row security filters SILENTLY to
    // the rows the owner can see, leaving stale scoped folds behind.
    ("epigraph_publicize_claims", 206),
    // 206's private -> team share changes `claims.owner_group_id`, which 115's
    // `claims_owner_immutable` refuses outside a privileged frame: every share
    // fails LOUD (42501) with nothing moved. 215 adds the same three steps as
    // publicize, with the same failure modes.
    ("epigraph_share_claims_with_team", 206),
    // 209, an agent's private default and the operator's setter. The READ
    // `epigraph_default_private` reads only `agents` (readable to every role),
    // so its answer does not change under a non-member owner; registered so
    // the pre-flight still sees an owner the guarded `OWNER TO` failed to set.
    ("epigraph_default_private", 209),
    // 209's setter fails LOUD for every operator call under a non-member
    // owner: its read of the FORCEd `operator_links` (definer-only read
    // policy) then sees no link, so every operator is refused (VIS05). The
    // agent's own call reaches 077's `agents_self_update` (its own row) and
    // the UPDATE moves; a foreign row would move 0 rows, which the body
    // refuses (VIS06) rather than auditing a change that did not happen.
    ("epigraph_set_agent_default_group", 209),
    // 212 (backlog f78526ad), the sealed-row vector guards on `claims` and
    // `evidence`. Both fail OPEN and QUIETLY under a non-member owner: their
    // only read is of the FORCEd `claim_encryption` / `evidence_encryption`,
    // which 077's policy then filters exactly as the writing session's own
    // read would, so a sealed row whose group the owner cannot see reads as
    // unsealed and its vector is admitted with no error. The owner is the
    // control here.
    ("epigraph_refuse_sealed_claim_vector", 212),
    ("epigraph_refuse_sealed_evidence_vector", 212),
    // 207, the bug-report intake (both bodies re-stated by 272, the write's
    // again by 527, which only adds the claim dedup lock). The write
    // fails LOUD under a non-member owner: its inserts into the FORCEd
    // `claims`, `reasoning_traces` and `evidence` are refused by their WITH
    // CHECK (the owner no longer passes `epigraph_definer_bypass()`), and
    // under an owner without INSERT on 272's `bug_report_intake_marks` its
    // marker INSERT is refused (42501), so no report is filed. Since 272 the
    // reporter's list reads that marker table (no grant but the maintenance
    // role's), so under an owner without SELECT on it, `epigraph_app` for
    // one, it fails LOUD too (42501), where 207's read of the FORCEd
    // `security_events` admitted no row.
    ("epigraph_submit_bug_report", 207),
    ("epigraph_my_bug_reports", 207),
    // 207's caller gate (shared by the write and the preflight). Under a
    // non-member owner (measured with `epigraph_app` owning it and EXECUTE
    // granted back to its maintenance-owned callers) its count of the FORCEd
    // `security_events` still sees the reporter's own `bug_report.submitted`
    // rows through `security_events_read`'s own-row arm (both callers pass
    // the stamped principal), so the limit holds (BUG08). On a database armed
    // for operator binding its last step, 166's `epigraph_require_role_holder`,
    // is EXECUTE-able by the maintenance role only and is checked against the
    // gate's owner, so every call that reaches it is refused 42501: the gate,
    // the write and the preflight then fail LOUD for every caller the earlier
    // checks pass. Disarmed, that step is skipped exactly as the claims
    // trigger skips it (`epigraph_operator_binding_armed()` is app-callable,
    // so the guard itself runs); the measured linked reporter under its limit
    // then passed and filed, as under the proper owner.
    ("epigraph_bug_report_gate", 207),
    ("epigraph_bug_report_preflight", 207),
    // 208, the authorship countersign definer (MCP `countersign_authorship`
    // and REST `POST /api/v1/papers/:id/authors/countersign`).
    // Its read and UPDATE of the FORCEd `operator_links` and of `edges` are
    // admitted by `epigraph_definer_bypass()` (the owner). Under a non-member
    // owner it fails CLOSED and loud for an operator acting for its agent
    // (the link read is filtered, so CSG02), and for the agent itself the
    // UPDATE of a world-owned authorship row is refused by 117's restrictive
    // update policy (42501): nothing is ever confirmed or declined that the
    // owner could not see.
    ("epigraph_countersign_authorship", 208),
    // 217, the two factor triggers (backlog a2c5f714): the application role
    // holds no INSERT / DELETE on `factors`, so they write it as their owner.
    // Under a non-member owner without the `factors` grant the edge mint
    // fails LOUD (every claim-claim edge INSERT is refused 42501 at the
    // factor INSERT, an outage of edge writes), and the retirement clear the
    // same way (every retirement refused). Under one that holds the grant the
    // mint's `claims` read is RLS-filtered, so an edge to a superseded claim
    // the owner cannot see is minted over, silently.
    ("auto_create_factor_from_edge", 217),
    ("deactivate_superseded_factors", 217),
    // 219, the `evolve_step` gate's unfiltered read of every workflow that
    // executes a step's lineage. Fails OPEN and SILENT under a non-member
    // owner: its reads of the FORCEd `edges` and `claims` are then filtered to
    // what the calling session reads, so a group plan's `executes` edge a
    // non-member cannot see is not returned, its authority is never checked,
    // and the gate admits an evolve of a step a hidden plan runs. That is the
    // stake this entry reports.
    ("epigraph_step_lineage_executors", 219),
    // 237, the row lock (a hierarchical outcome report's and `add_step`'s plan
    // lock) and the outcome counter write on a `workflows` row the caller
    // READS (237 narrows the row's UPDATE policy to writers of its owner
    // group). Both fail CLOSED under a non-member owner: the bodies' reads and
    // UPDATE are then row-security filtered as the caller's would be, so the
    // lock answers "no row" for a caller that does not write the owner group
    // (every such reader's report is answered not-found, and such a caller's
    // `add_step` runs unlocked) and the counter write raises WFO04 (loud).
    // The owner is load-bearing.
    ("epigraph_workflow_lock_readable", 237),
    ("epigraph_workflow_record_outcome", 237),
    // 237, the audited admin deprecation of a `workflows` row the admin does
    // not write (no request path calls it, ruling 99bf36ee). Fails CLOSED under
    // a non-member owner: its UPDATE is row-security filtered, so the
    // deprecation is refused as unchanged-but-live, and its audit INSERT is
    // refused by `security_events_append`. The owner is load-bearing.
    ("epigraph_admin_deprecate_workflow_row", 237),
    // 364 (re-bodied by 435: an ADMIN of the plan's owner group),
    // `delete_step`'s retirement of a plan's `executes` membership edge
    // (backlog 99f6dd92). Fails CLOSED under a non-member owner: its UPDATE is
    // row-security filtered to the edges the caller's own group owns, so an
    // admin of the plan's owner group is refused (WFO05, loud) on every edge
    // another writer's group owns (a plan the shared system agent ingested).
    // The owner is load-bearing.
    ("epigraph_retire_plan_members", 364),
    // 414 (re-bodied by 435: a writer of the plan's owner group, or the
    // audited `claims:admin` arm), `add_step`'s write of a public plan's
    // `executes` edge owned by the plan's group. Fails CLOSED under a
    // non-member owner: its INSERT of an edge owned by the plan's group is
    // refused by `edges_tenancy`'s WITH CHECK for exactly the callers it
    // exists for, and its audit row is attributed to the principal (admitted
    // either way). The owner is load-bearing.
    ("epigraph_add_plan_member", 414),
    // 482, a workflow edit's link out of a plan claim another group owns.
    // Fails CLOSED under a non-member owner as 414's does: its INSERT of an
    // edge owned by the source claim's group is refused by `edges_tenancy`'s
    // WITH CHECK for exactly the callers it exists for. The owner is
    // load-bearing.
    ("epigraph_add_plan_claim_link", 482),
    // 482, its twin for the `step_follows` link a mid-chain `add_step` takes
    // out. Under a non-member owner its DELETE matches nothing and it answers
    // `WFO09`, so every such edit is refused. The owner is load-bearing.
    ("epigraph_remove_plan_step_link", 482),
    // 268 (backlog bedd59b7 / 24a9f4fa), the content-free, paged prompt-history
    // read behind 161's gate, for the GET /api/v1/agents/:id/prompt-history
    // listing. It reads the FORCEd `agent_prompt_snapshots` and
    // `agent_succession`, whose read policy admits only
    // `epigraph_definer_bypass()`: under a non-member owner it sees no
    // succession and no snapshot, so every listing answers "this agent ran
    // nothing and has no lineage" (quiet, the stake that makes the owner a
    // control here).
    ("epigraph_agent_prompt_history_meta", 268),
    // 276 (backlog aaaf3cad), the one-file prompt-history read behind 161's
    // gate, for GET /api/v1/agents/:id/prompt-history/blobs/:hash. It reads
    // the FORCEd `agent_succession`, `agent_prompt_snapshots` and
    // `agent_prompt_blobs`, whose read policy admits only
    // `epigraph_definer_bypass()`: under a non-member owner it sees no
    // snapshot, so every file read answers "no readable snapshot names it"
    // (a 404; quiet, the stake that makes the owner a control here).
    ("epigraph_agent_prompt_history_blob", 276),
    // 115, owner-scoped DELETE. Two fail CLOSED under a non-member owner: the
    // writability helper's read of `claims` / `evidence` is RLS-filtered (a node
    // the session cannot see answers false, which it would anyway), and the
    // cascade definer's DELETE is refused by the restrictive policies, so the
    // cascade reports CD02-shaped failures instead of invalidating. The third
    // does NOT fail loudly: the node-delete edge trigger's DELETE is filtered,
    // so an owner deleting its own claim silently leaves world-owned edges
    // pointing at the deleted row. That is the stake this entry reports.
    ("epigraph_session_writes_node", 115),
    // Re-bodied by 117 (owner arm only) and 194 (retracted rows kept); the
    // stake above is unchanged by either.
    ("epigraph_cascade_delete_edge_bbas", 115),
    ("epigraph_cascade_delete_node_edges", 115),
    // 194 (H10), the purge-grant helper the retracted-row delete guard calls.
    // Fails CLOSED under a non-member owner: such an owner holds no privilege
    // on `mass_function_purge_grants` (only `epigraph_maintenance` does), so
    // its read is refused and every delete of a retracted row, the purge
    // definer's included, errors with nothing deleted (loud). Since 251 its
    // owner is the ledger's (`LEDGER_OWNER_ROLE`), which the ownership check
    // accepts for it and `verify_bba_guard_owner` checks.
    ("epigraph_mf_purge_granted", 194),
    // 194 (H10), the audited purge of retracted mass functions. Fails CLOSED
    // under a non-member owner: its grant INSERT is refused (no privilege on
    // the grant table) and its `security_events` audit INSERT by the tenancy
    // policies, so every purge errors with nothing deleted (loud), and a
    // claim or frame delete that needs one stays refused SR09.
    ("epigraph_purge_mass_functions", 194),
    // 116, the attested retire of a former shared HTTP signer (batch HTTP-id).
    // Deferred for 107's reason, and fails CLOSED the same way under a
    // non-member owner: the tenancy policies refuse its link and audit writes.
    ("epigraph_link_retired_shared_signer", 116),
    // 117, the cascade deferral (D9; redefined by 120, which re-owns it again).
    // Every deferred cascade on the application role goes through it. Under a
    // non-member owner it fails CLOSED: its `cascade.*` security_events INSERT
    // is refused by 117's restrictive `security_events_cascade_privileged`
    // (the definer bypass is false), so every request that must defer its
    // cascade (supersede, dedup, consolidate, match-candidate retire) errors
    // with nothing recorded. The stake is those write paths OFF.
    ("epigraph_record_cascade_deferral", 117),
    // 118, the credential-table definers (W11). 118 revokes the application
    // role's direct UPDATE / DELETE on the credential tables, so these bodies
    // are the only way the request path rotates, revokes or consumes a
    // credential. Under an APP-owned body they fail CLOSED with 42501 (a login
    // and token outage, loud); under the migration runner's superuser they
    // keep working with more authority than intended, as 083's entry
    // describes, and nothing but this check reports it.
    ("epigraph_refresh_token_on_reuse", 118),
    ("epigraph_refresh_token_check", 118),
    ("epigraph_refresh_token_rotate", 118),
    ("epigraph_refresh_token_revoke", 118),
    ("epigraph_refresh_token_revoke_by_hash", 118),
    ("epigraph_refresh_token_revoke_client", 118),
    ("epigraph_oauth_code_consume", 118),
    ("epigraph_oauth_session_to_consent", 118),
    ("epigraph_oauth_session_take", 118),
    ("epigraph_oauth_client_lock_for_link", 118),
    ("epigraph_oauth_client_link_agent", 118),
    // 348 adds a four-argument overload (the approval that names an agent's
    // owner), also re-owned to the maintenance role; this entry checks every
    // overload of the name (the worst-owned one is reported).
    ("epigraph_oauth_client_approve", 118),
    ("epigraph_agent_key_set_status", 118),
    // 120, writer-owned edges (D8). The scope predicate is IMMUTABLE SQL and
    // reads no table, so its owner changes no answer; it is registered because
    // the tenancy trigger (a maintenance-owned definer) must hold EXECUTE on
    // it, which the migration grants to the maintenance role. The legacy
    // re-own fails CLOSED under a non-member owner: its `edges` UPDATE is
    // refused by 117's owner-scoped policy, so it re-owns nothing with an
    // error, which a green pre-flight must not hide.
    ("epigraph_edge_writer_scope", 120),
    ("epigraph_reown_legacy_edges_to_signer", 120),
    // 413, an edge with a workflow end owned by its source end's group. The
    // predicate is IMMUTABLE SQL and reads no table, registered for the same
    // EXECUTE-grant reason as 120's scope: the tenancy trigger and the
    // publicize definer (maintenance-owned) call it.
    ("epigraph_edge_source_owned", 413),
    // 482, a claim-to-claim edge owned by its source claim's group: an
    // IMMUTABLE SQL function, registered for 413's reason (the same two
    // maintenance-owned callers, and the privatization re-meet).
    ("epigraph_edge_claim_source_owner", 482),
    // 122, operator binding. The four reads fail OPEN in the dangerous
    // direction under a non-member owner, which is why they are registered:
    // `operator_links` is FORCEd and admits only a definer frame, so an
    // unbypassed `epigraph_author_binding` reads no link and every linked
    // agent reads as UNBOUND -- once armed, every claim write by an operated
    // agent is refused (an outage, loud). `epigraph_is_human_operator` loses
    // its operator arm the same way. The arming definer's INSERT is refused by
    // the grant set, so arming fails loudly. The trigger body only calls the
    // check, so its owner decides whether the check is reachable at all.
    ("epigraph_is_human_operator", 122),
    ("epigraph_author_binding", 122),
    ("epigraph_operator_binding_enforced", 122),
    ("epigraph_require_bound_author", 122),
    ("epigraph_claims_require_operator_binding", 122),
    ("epigraph_arm_operator_binding", 122),
    // Section 1b (a linked agent writes only where its operator writes). Under
    // a non-member owner `group_memberships` reads are filtered, so no operator
    // "writes" any group and every linked agent's write is refused (loud).
    ("epigraph_operator_writes_group", 122),
    ("epigraph_operator_scope_exempt", 122),
    ("epigraph_require_operator_scope", 122),
    ("epigraph_group_memberships_operator_scope", 122),
    // Section 1c (OB7): the human-operator registry. Under a non-member owner
    // the registration INSERT and the audit row are refused (loud); the link
    // record trigger reads no registry row and refuses every NEW link (loud).
    ("epigraph_register_human_operator", 122),
    ("epigraph_revoke_human_operator", 122),
    ("epigraph_operator_links_operator_is_human", 122),
    // The registry's own triggers (review SEC-8) and the link audit (SEC-12):
    // under a non-member owner their `security_events` INSERTs are refused, so
    // every registration, revoke and link fails CLOSED (loud).
    ("epigraph_human_operators_guard_insert", 122),
    ("epigraph_human_operators_guard_update", 122),
    ("epigraph_human_operators_audit", 122),
    ("epigraph_operator_links_audit", 122),
    // The writer binding (review SEC-1/2/4/10). `epigraph_human_of` reads the
    // FORCEd `operator_links`: unbypassed it finds no link, so every linked
    // writer reads as belonging to no human (refused, loud) and a retired
    // author's supersede by its human is refused. The rest only call it.
    ("epigraph_human_of", 122),
    ("epigraph_operator_binding_armed", 122),
    ("epigraph_require_bound_writer", 122),
    ("epigraph_require_writer_scope", 122),
    ("epigraph_require_attributable", 122),
    // The legacy-author tie: under a non-member owner its reads of the FORCEd
    // tier-A tables and of `operator_links` are filtered and its link INSERT is
    // refused by 107's definer-only policy, so it fails CLOSED (links nothing,
    // or errors); the stake is the tie silently skipped.
    ("epigraph_link_legacy_authors", 122),
    // 123, the custodian role. Every body reads a FORCEd table
    // (`role_assignments`, `platform_roles`, `instance_admins`,
    // `security_events`, `edges`) or writes one through a policy that admits
    // only `epigraph_definer_bypass()`: under a non-member owner the role
    // readers find no assignment (every custodian reads as none: authority
    // fails CLOSED, loud), the guards and audit trigger are refused their
    // reads and `platform.` rows (every grant and end fails, loud), and the
    // custodial-act recorder is refused its audit INSERT.
    // `epigraph_is_instance_admin` (83) and the 122 checks 123 re-bodies keep
    // their entries above.
    ("epigraph_platform_roles_guard_update", 123),
    ("epigraph_live_role_assignment", 123),
    ("epigraph_role_assignments_guard_insert", 123),
    ("epigraph_role_assignments_guard_update", 123),
    ("epigraph_role_assignment_for", 123),
    ("epigraph_holds_role", 123),
    ("epigraph_role_assignments_audit", 123),
    ("epigraph_grant_role", 123),
    ("epigraph_end_role_assignment", 123),
    ("epigraph_record_custodial_act", 123),
    ("epigraph_platform_audit", 123),
    ("epigraph_refuse_role_node_subject", 123),
    ("epigraph_operator_links_refuse_role_holder", 123),
    ("epigraph_instance_admins_frozen", 123),
    ("epigraph_human_operators_mirror_instance_admins", 123),
    // 124, passkeys. Every body reads or writes a FORCEd table
    // (`passkey_enrollments`, `person_authenticators`, `operator_links`,
    // `security_events`) through a policy that admits only a privileged
    // session or `epigraph_definer_bypass()`. Under a non-member owner the
    // completion guard reads no enrollment (every completion refused ELV04,
    // loud), the audit triggers are refused their `platform.` rows (every
    // ticket, completion and revoke fails, loud) and the ceremony reader
    // serves nothing (loud) -- but both ELV01 guards read no `operator_links`
    // row either, so a registered human linked as another human's agent would
    // be ADMITTED (fail-OPEN): the stake that makes the owner a control here.
    ("epigraph_passkey_enrollments_guard_insert", 124),
    ("epigraph_passkey_enrollments_guard_update", 124),
    ("epigraph_person_authenticators_guard_insert", 124),
    ("epigraph_person_authenticators_guard_update", 124),
    ("epigraph_passkey_enrollments_audit", 124),
    ("epigraph_person_authenticators_audit", 124),
    ("epigraph_create_passkey_enrollment", 124),
    ("epigraph_enrollment_for_ceremony", 124),
    ("epigraph_set_passkey_enrollment_challenge", 124),
    ("epigraph_complete_passkey_enrollment", 124),
    ("epigraph_revoke_passkey", 124),
    // 125, elevation. Every body reads or writes a FORCEd table
    // (`elevation_tickets`, `elevation_sessions`, `person_authenticators`,
    // `role_assignments`, `security_events`) through a policy that admits only
    // a privileged session or `epigraph_definer_bypass()`. Under a non-member
    // owner the ticket guard reads no passkey and no assignment (every ticket
    // refused ELV02, loud), the session guard reads no ticket (every
    // confirmation refused ELV06, loud), and `epigraph_is_elevated` /
    // `epigraph_elevation_live` read no session (never elevated: fail-closed)
    // -- but the END TRIGGERS would update no session and say nothing: a
    // revoked assignment, registration, family, client or passkey would leave the row
    // un-ended, the trail without its `platform.elevation_ended`, and the
    // family's one-session slot taken. Authority still ends (the computed
    // check re-reads the assignment), the record does not: the stake.
    ("epigraph_live_elevating_assignment", 125),
    ("epigraph_family_of_person_is_live", 125),
    ("epigraph_elevated_access_ready", 125),
    ("epigraph_elevation_session_is_live", 125),
    ("epigraph_elevation_tickets_guard_insert", 125),
    ("epigraph_elevation_tickets_guard_update", 125),
    ("epigraph_elevation_sessions_guard_insert", 125),
    ("epigraph_elevation_sessions_guard_update", 125),
    ("epigraph_elevation_tickets_audit", 125),
    ("epigraph_elevation_sessions_audit", 125),
    ("epigraph_end_elevations_on_assignment_revoke", 125),
    ("epigraph_end_elevations_on_operator_revoke", 125),
    ("epigraph_end_elevations_on_family_revoke", 125),
    ("epigraph_end_elevations_on_client_revoke", 125),
    ("epigraph_end_elevations_on_passkey_revoke", 125),
    ("epigraph_end_expired_elevations", 125),
    ("epigraph_create_elevation_ticket", 125),
    ("epigraph_ticket_for_ceremony", 125),
    ("epigraph_set_elevation_ticket_challenge", 125),
    ("epigraph_passkeys_for_ticket", 125),
    ("epigraph_confirm_elevation", 125),
    ("epigraph_redeem_elevation_ticket", 125),
    ("epigraph_elevation_live", 125),
    ("epigraph_end_elevation", 125),
    ("epigraph_is_elevated", 125),
    // 127, the elevated-access log. Every body reads or writes FORCEd tables
    // (`elevated_access`, `elevation_sessions`, `group_memberships`, every
    // owner-group table the recorder attributes) through policies that admit
    // only a privileged session or `epigraph_definer_bypass()`. Under a
    // non-member owner the recorder reads no session (`SELECT ... STRICT`
    // raises: every elevated request refused, loud and fail-closed), the
    // insert guard reads no session (ELV03, loud), the admin-group helper
    // returns no group (the subject reads nothing: fail-closed) and the audit
    // reader returns no row -- but the recorder's ATTRIBUTION would read none
    // of the rows it attributes and record every elevated request with an
    // EMPTY group list, silently: the subjects would never see it. The stake.
    ("epigraph_elevated_access_guard_insert", 127),
    ("epigraph_elevated_access_guard_change", 127),
    ("epigraph_admin_group_ids", 127),
    ("epigraph_record_elevated_access", 127),
    ("epigraph_elevated_access_audit", 127),
    // 128, the admin-scope arming switch. The guard, the audit trigger and
    // the setter only need the owner's grant on `admin_scope_enforcement`
    // (UPDATE of armed and reason, granted to the maintenance role) and
    // `security_events`; under a non-member owner they fail LOUD (42501 on
    // every arm or disarm). The armed read fails loud too, which the mint
    // chokepoint treats as armed (it strips). The stake is the would-strip
    // recorder: it reads `oauth_clients` and the rate-limit window in
    // `security_events` through policies that admit only a privileged
    // session or `epigraph_definer_bypass()`, so under a non-member owner it
    // finds no client and refuses every record (ADS03), and the token
    // endpoint only WARNS on a failed record: the measurement that gates
    // arming would read zero, silently.
    ("epigraph_admin_scope_enforcement_guard", 128),
    ("epigraph_admin_scope_enforcement_audit", 128),
    ("epigraph_admin_scopes_armed", 128),
    ("epigraph_set_admin_scope_enforcement", 128),
    ("epigraph_record_admin_scope_would_strip", 128),
    // 130, pending admin acts. (130 also re-bodies 123's and 124's guards,
    // audit and recorder, and adds act-taking overloads of 123's and 124's
    // maintenance definers: those names are registered at 123 / 124 above.)
    // The stake: the act table's guards, audit and the consumer read
    // `pending_admin_acts`, `elevation_sessions`, `person_authenticators` and
    // `role_assignments` through policies that admit only a privileged session
    // or `epigraph_definer_bypass()`. Under a non-member owner the proposal
    // fails LOUD (its insert guard finds no live session: ELV07) and so do the
    // ceremony definers (no act: ELV08), but `epigraph_has_live_passkey` reads
    // NO passkey, so every ELV10 requirement silently lifts: a passkey
    // holder's unconfirmed grant, end, custodial supersede or later enrollment
    // is admitted as a bootstrap act. That is the failure this entry exists to
    // catch.
    ("epigraph_has_live_passkey", 130),
    ("epigraph_pending_admin_acts_guard_insert", 130),
    ("epigraph_pending_admin_acts_guard_update", 130),
    ("epigraph_pending_admin_acts_audit", 130),
    ("epigraph_consume_admin_act", 130),
    ("epigraph_propose_admin_act", 130),
    ("epigraph_act_for_ceremony", 130),
    ("epigraph_set_admin_act_challenge", 130),
    ("epigraph_passkeys_for_act", 130),
    ("epigraph_confirm_admin_act", 130),
    // 131, a person reads their own admin acts. The stake: it reads
    // `pending_admin_acts`, whose policy admits only a privileged session or
    // `epigraph_definer_bypass()`; under a non-member owner it lists NOTHING,
    // silently (an empty list reads as "no acts", not as an error), so a
    // proposer could not see the act waiting for its passkey.
    ("epigraph_admin_acts_of_principal", 131),
    // 141, durable access-token revocation (drain U003). The ONLY write path
    // into `revoked_access_tokens`: 141 revokes every application-role write
    // on that table. Under an APP-owned body it fails CLOSED with 42501
    // (`/oauth/revoke` answers 500 and records nothing, loud); under the
    // migration runner's superuser it keeps working with more authority than
    // intended (083's case). The table has no row security, so a non-member
    // owner changes nothing else.
    ("epigraph_access_token_revoke", 141),
    // 148, the system-agent registry. Under a non-member owner the guard's
    // `operator_links` read is filtered (FORCEd, definer-only), so its
    // "operates other agents" and "retired operator link" refusals fail OPEN;
    // its `platform_roles` read (FORCEd) misses the role nodes, so that refusal
    // fails OPEN too. The audit trigger's `operator.system_agent` row and the
    // definer's INSERT fail CLOSED (loud: nothing registers). The three guards
    // on `agents`, `human_operators` and `operator_links` read only
    // `system_agents`, which has no row security, so they keep refusing under
    // any owner.
    ("epigraph_system_agents_guard_insert", 148),
    ("epigraph_system_agents_immutable", 148),
    ("epigraph_system_agents_audit", 148),
    ("epigraph_register_system_agent", 148),
    ("epigraph_agents_refuse_registered_system_key", 148),
    ("epigraph_human_operators_refuse_system_agent", 148),
    ("epigraph_operator_links_refuse_retired_system_agent", 148),
    // 149, the author-binding allowlist (binding arm (c)). It also re-bodies
    // `epigraph_author_binding` and `epigraph_human_of` (registered at 122).
    // The read helper is the control: under a non-member owner its read of the
    // FORCEd `operator_links` sees NO link, so a linked agent (or an operator of
    // agents) with a planted allowance would read as allowlisted. That fails
    // OPEN (the insert guard refuses such a row, but the read-time conjunct is
    // lost). Its `human_operators`, `oauth_clients` and `system_agents` reads
    // have no row security and are unaffected.
    ("epigraph_allowlisted_operator", 149),
    // The insert and update guards read `operator_links` the same way: under a
    // non-member owner a linked agent would be admitted (fail-open at write).
    ("epigraph_author_binding_clients_guard_insert", 149),
    ("epigraph_author_binding_clients_guard_update", 149),
    // Reads nothing; registered so the re-own ratchet sees every 149 definer
    // (it refuses loudly under any owner).
    ("epigraph_author_binding_clients_refuse_delete", 149),
    // Its `platform.` INSERT is refused under a non-member owner (123's
    // restrictive policy), so every allowance and revoke fails CLOSED (loud).
    ("epigraph_author_binding_clients_audit", 149),
    // The two maintenance definers: their writes meet the table's grants and
    // the audit above, so a wrong owner fails loudly.
    ("epigraph_allow_author_binding_client", 149),
    ("epigraph_revoke_author_binding_client", 149),
    // The link guard runs inside a definer frame on a FORCEd table: under a
    // non-member owner its `operator_links` read is filtered, so the re-link
    // skip never fires, while the allowance read still works (loud refusals
    // only).
    ("epigraph_operator_links_refuse_allowlisted_agent", 149),
    // 161, agent identity lineage. The registration writes three FORCEd tables
    // whose policies admit only `epigraph_definer_bypass()`, plus `agents`,
    // `agent_keys`, the link tables and `security_events` (whose
    // `agent.identity_` family is reserved to the same arm): under a
    // non-member owner every registration is refused (loud). The history read
    // reads the same FORCEd tables through the same arm: under a non-member
    // owner it returns the lineage with no snapshot at all, i.e. "this agent
    // ran nothing" (quiet, the stake that makes the owner a control here).
    ("epigraph_register_agent_identity", 161),
    ("epigraph_agent_prompt_history", 161),
    // 161 (review CR6), the re-runnable identity-legacy key backfill. It skips
    // a host-registered identity by reading `agent_prompt_snapshots`, a FORCEd
    // table whose policy admits only `epigraph_definer_bypass()`: under a
    // non-member owner that read sees no snapshot, so a cut-over re-run gives
    // every keyed identity a legacy row it must never have (quiet, and in the
    // direction of binding a key that never signs).
    ("epigraph_backfill_legacy_agent_keys", 161),
    // 164, the keyless team-group verbs. Each body refuses any session that is
    // not a maintenance member (or a superuser), and the FORCEd reads it makes
    // (`groups`, `group_memberships`) are admitted by the CALLER's
    // `epigraph_bypass()` arm, which keys on `session_user`, so a wrong owner
    // does not filter them. The owner decides the table privileges the writes
    // run with: under an application-role owner the `groups` /
    // `group_memberships` / `security_events` writes fail CLOSED (42501, loud);
    // under the migrating superuser (a no-opped `OWNER TO`) they keep working
    // with more authority than intended (083's case). Registered so the re-own
    // ratchet sees every 164 definer.
    ("epigraph_create_team_group", 164),
    ("epigraph_team_group_add_member", 164),
    ("epigraph_team_group_remove_member", 164),
    ("epigraph_team_group_set_member_role", 164),
    // 164 (review), the roster guard on `group_memberships`. It reads
    // `groups` (FORCEd) to decide whether a row belongs to a verb-made group.
    // Under a non-member owner that read is filtered for an application
    // caller, so every group reads as "not verb-made" and the guard admits
    // every application write (QUIET, the direction that reopens the roster
    // to any stamped admin or creator). The gate itself keys on
    // `session_user`, which no owner changes.
    ("epigraph_team_group_roster_verbs_only", 164),
    // 077's viewer group-set read, re-stated by 164 (a verb-made group's row
    // counts only while its member belongs to a registered human). It reads
    // `group_memberships` and `groups` (FORCEd) for a caller that has no
    // principal stamped yet (`Viewer::resolve` runs before the stamp exists):
    // under a non-member owner both reads are filtered to nothing, and every
    // viewer resolves to public-only (loud, fail-closed).
    ("epigraph_live_memberships", 77),
    // 165, role-derived group membership. The four table triggers of
    // `group_role_bindings` read `platform_roles` and `groups` and write
    // `security_events` (`platform.` family): under a non-member owner the
    // audit insert is refused by 123's privileged-prefix policy (loud), and
    // the guards' catalog read is unfiltered (`platform_roles` is public).
    ("epigraph_group_role_bindings_guard_insert", 165),
    ("epigraph_group_role_bindings_guard_update", 165),
    ("epigraph_group_role_bindings_refuse_delete", 165),
    ("epigraph_group_role_bindings_audit", 165),
    // The three binding verbs write `agents`, `platform_roles` and the
    // bindings: under an application-role owner each write fails CLOSED
    // (42501); under the migrating superuser they keep working with more
    // authority than intended (083's case).
    ("epigraph_bind_group_role", 165),
    ("epigraph_define_group_role", 165),
    ("epigraph_end_group_role_binding", 165),
    // The derivation and the roster read the
    // FORCEd `group_role_bindings`, `role_assignments` and `group_memberships`
    // through `epigraph_definer_bypass()`: under a non-member owner every
    // read is filtered to nothing, so nobody derives anything (fail-closed,
    // QUIET: role members silently lose the group).
    ("epigraph_role_derived_memberships", 165),
    ("epigraph_group_role_roster", 165),
    // 166, role-attached agents. `role_agents` is FORCEd and admits only a
    // privileged session or a maintenance-owned definer frame. The guards and
    // the audit run in a definer frame: under a non-member owner the insert
    // guard's overlap read sees no row (quiet: a duplicate attachment lands)
    // and the audit's `platform.` row is refused (loud). The lineage copy
    // reads FORCEd `agent_succession` through the same arm: under a
    // non-member owner it sees no successor (quiet: the running successor
    // of an attached identity stays unattached). The verbs' writes are
    // refused by the policies (loud). The gate reads `role_agents` and
    // `role_assignments` (both FORCEd) through the same arm: under a
    // non-member owner it would see no attachment and read every role's
    // agent as UNATTACHED, so it checks its own frame first and fails CLOSED
    // (loud: every armed claim write is refused ROL01 and epigraph-mcp
    // refuses to boot). The question and the check only call the gate.
    // The lineage copy also reads FORCEd `agent_prompt_snapshots` to FLAG a
    // SHARED successor it attaches: under a non-member owner it sees no
    // snapshot and writes no flag (quiet, audit only: the successor is
    // attached either way). `epigraph_role_agent_write_check` (the
    // statement trigger on every app-writable table; 434 dropped its claims
    // row trigger) calls the maintenance-only check: under a non-member owner
    // it is denied EXECUTE and every armed application write fails 42501
    // (loud).
    // `epigraph_agent_is_retired` calls `epigraph_human_of`, whose EXECUTE is
    // the maintenance role's: under a non-member owner every armed claim
    // update, delete or restatement that reaches it fails 42501 (loud).
    ("epigraph_role_agents_guard_insert", 166),
    ("epigraph_role_agents_guard_update", 166),
    ("epigraph_role_agents_audit", 166),
    ("epigraph_role_agents_follow_lineage", 166),
    ("epigraph_attach_agent_to_role", 166),
    ("epigraph_detach_agent_from_role", 166),
    ("epigraph_role_agent_gate", 166),
    ("epigraph_role_agent_may_run", 166),
    ("epigraph_require_role_holder", 166),
    ("epigraph_agent_is_retired", 166),
    ("epigraph_role_agent_write_check", 166),
    // 180, legacy fleet parents. The rule reads `agents` (FORCEd, but its
    // SELECT policy admits every row), `operator_links` (FORCEd; read only
    // by a maintenance session or a maintenance-owned definer frame) and
    // `agent_keys`, `human_operators` and `oauth_clients` (no RLS). The
    // registration calls it on the attestor's session, which is not a
    // maintenance session, so under a non-member owner the `operator_links`
    // read sees no row, the operator-link conjunct is false and every legacy
    // parent is refused AID03: fail CLOSED (quiet, the host falls back to a
    // parentless registration and alerts). The `human_operators` and
    // `oauth_clients` legs are NOT EXISTS reads: no owner filters them today
    // (no RLS; an owner without SELECT fails loudly, 42501), but they would
    // fail OPEN on their own if those tables were ever put under RLS. The
    // link leg still fails the whole rule closed in that case.
    ("epigraph_is_legacy_fleet_parent", 180),
    // The record runs only for a maintenance session, whose own
    // `epigraph_bypass()` (keyed on `session_user`) admits its reads of the
    // FORCEd `operator_links`, `agent_prompt_snapshots` and
    // `agent_succession` under any owner. Its `agent_succession` INSERT is
    // admitted only by `epigraph_definer_bypass()` (the owner), so under a
    // non-member owner every record is refused and the transaction writes
    // nothing: fail CLOSED (loud).
    ("epigraph_record_legacy_succession", 180),
    // 181 (ruling R-56), the group admin's re-key mark. Under a non-member
    // owner its `groups` UPDATE meets `groups_tenancy` as the session and is
    // refused for every admin who did not create the group (42501, loud: the
    // member removal is refused whole, the pre-181 behaviour); its GRA02 arm
    // refuses a filtered UPDATE rather than dropping the mark silently.
    ("epigraph_mark_group_reseal_required", 181),
    // 191 (backlog 4dec90c2), the audited retire of a live operator link. It
    // runs only for a maintenance session, whose `epigraph_bypass()` admits
    // its read of the FORCEd `operator_links`; its UPDATE is admitted only by
    // `operator_links_definer_retire` (`epigraph_definer_bypass()`, the
    // owner) and needs the owner's column grant, so under a non-member owner
    // every retire is refused (42501, loud) and nothing is written: fail
    // CLOSED.
    ("epigraph_retire_operator_link", 191),
    // 198, the agent-lookup card's disclosed roles (find_agent / get_agent).
    // Its read of the FORCEd `role_assignments` is admitted by
    // `epigraph_definer_bypass()` (the owner). Under a non-member owner the
    // read is filtered to the session principal's own rows: fail CLOSED,
    // fewer roles shown, never more.
    ("epigraph_disclosed_role_assignments", 198),
    // 213 (backlog 950696a1), single use of an agent's client_credentials
    // assertion: the ONLY write path into `oauth_assertion_nonces`, whose
    // application-role DML 213 revokes. Under an APP-owned body it fails
    // CLOSED with 42501 (every agent client_credentials and refresh grant
    // answers 500 and nothing is minted, loud); under the migration runner's
    // superuser it keeps working with more authority than intended (083's
    // case). The table has no row security, so a non-member owner changes
    // nothing else.
    ("epigraph_oauth_assertion_nonce_consume", 213),
    // 238 (backlog b5f6883b), 074's sealed-claim widening guard, re-stated as
    // a definer trigger body. Fails OPEN and QUIETLY under a non-member owner:
    // its only read is of the FORCEd `claim_encryption`, which 077's policy
    // then filters exactly as the updating session's own read would, so a
    // sealed claim whose ciphertext group the owner cannot see reads as
    // unsealed and is made public with no error. The owner is the control.
    // NOT version-gated, unlike the other entries here: the presence gate in
    // `applicable_definer_functions` skips only a MISSING function, and 074
    // has installed this name (as an INVOKER body) since long before 238, so
    // the entry is always checked and `238` only names the migration in a
    // NOTE. On a database between 074 and 237 whose migration runner is
    // neither a superuser nor a member of `epigraph_maintenance`, `verify`
    // from a 238-aware binary therefore reports 074's invoker body as a
    // FAIL although its owner does not matter yet; apply 238 and re-run. The
    // same caveat `DEFINER_FUNCTIONS` records for its 070 bodies.
    ("epigraph_claims_block_widening", 238),
    // 239 (backlog 54018ca1), agent-key rotation: retires a key and records
    // its successor in one call, executed by maintenance sessions only (239
    // revokes the application role's INSERT on `agent_keys` and grants it no
    // EXECUTE here). Under an APP-owned body it would run with the
    // application role's rights and fail CLOSED with 42501 on the INSERT
    // (nothing written, loud); under the migration runner's superuser it
    // keeps working with more authority than intended (083's case).
    // `agent_keys` has no row security, so a non-member owner changes nothing
    // else.
    ("epigraph_agent_key_rotate", 239),
    // 240 (backlog 88cf603b), a recorded run's stamp from its workflow. Its
    // reads of the FORCEd `workflows` and `claims` are admitted for every
    // writer by `epigraph_definer_bypass()` (the owner). Under a non-member
    // owner they are filtered to what the session itself reads, so a run of
    // a workflow the session cannot read is refused 23503 instead of 42501:
    // fail CLOSED (loud). Not measured: a filtered `workflows` row whose id is
    // also a readable claim's would take the claim's pair.
    ("epigraph_behavioral_execution_inherit_tenancy", 240),
    // 240, the runs-follow-their-workflow re-stamp (AFTER UPDATE of a
    // `workflows` row's pair). Its UPDATE is admitted by
    // `behavioral_executions_maintenance_update`: `epigraph_bypass()` (keyed
    // on `session_user`, so a maintenance session's re-tenant still follows
    // under any owner) or `epigraph_definer_bypass()` (the owner). Under a
    // non-member owner a re-tenant made from any other session (a
    // maintenance-owned definer the application calls, for one) matches no
    // run and raises nothing: fail OPEN (quiet). The narrowed workflow's runs
    // keep the old pair and stay readable to its old readers; only the
    // operator CLIs' `tables::RunsFollow` check would notice.
    ("epigraph_workflow_behavioral_executions_follow", 240),
    // 240, the same re-stamp for a flat workflow CLAIM's runs (AFTER UPDATE of
    // a claim's pair). The same stake as the `workflows` re-stamp above: fail
    // OPEN (quiet). Its read of `workflows` (to leave a hierarchical id to
    // that trigger) is filtered too under a non-member owner; not measured.
    ("epigraph_claim_behavioral_executions_follow", 240),
    // 250 (backlog a278f16d), the events provenance guards. Both fail CLOSED
    // under a non-member owner, which holds no privilege on
    // `mass_function_masses_writes` (only `epigraph_maintenance` does): the
    // AFTER trigger body's upsert is refused, so every `mass_functions` INSERT
    // and every masses UPDATE errors 42501 with nothing written (loud, every
    // BBA write halted); the `events` guard's read of that table is refused,
    // so every `claim.assessed` record from a non-bypass session errors
    // (the assess path refused). Its bypass arm reads `epigraph_bypass()`
    // (session_user), which the owner does not change. Under the migration
    // runner's superuser both keep working with more authority than intended.
    ("epigraph_mass_function_masses_written", 250),
    ("epigraph_events_assessment_guard", 250),
    // 254 (backlog 7149132e), the cycle walk of MCP `link_hierarchical`'s
    // workflow references (`EdgeRepository::reaches_in_force_conn`). Its read
    // of the FORCEd `edges` is admitted by `epigraph_definer_bypass()` (the
    // owner). Under a non-member owner the walk is row-security filtered to
    // the calling session's stamp, so a cycle closed through an edge that
    // session cannot read is admitted: fail OPEN, the defect the function
    // closes. The owner is load-bearing.
    ("epigraph_edges_reach", 254),
    // 255 (backlog 9ee6799d), the operator's audited write of
    // `papers.licence`, whose application-role INSERT and UPDATE 255 revokes.
    // Under a non-member owner it fails CLOSED: its `security_events` audit
    // INSERT is refused by `security_events_paper_licence_privileged` (no
    // `epigraph_definer_bypass()`), so every set errors 42501 and the licence
    // UPDATE rolls back with it (loud). Under the migration runner's
    // superuser it keeps working with more authority than intended.
    ("epigraph_set_paper_licence", 255),
    // 259 (backlog a1474e22), the outcome reports' unfiltered plan skeleton:
    // a plan's `executes` edges and `step_follows` pairs with every claim the
    // caller does not read masked. Fails OPEN and SILENT under a non-member
    // owner: its reads of the FORCEd `edges` and `claims` are then filtered to
    // what the calling session reads, so a hidden unindexed step inside a
    // plan's chain is invisible to it too, and a report's `step_index` is
    // attributed to the step one slot further on with no signal. That is the
    // stake this entry reports.
    ("epigraph_plan_step_skeleton", 259),
    // 260 (backlog 969f01f6), the `edges_tenancy_declared` trigger body that
    // records an edge's declared tenancy. It reads each endpoint through
    // `epigraph_node_tenancy`, which is revoked from PUBLIC: under an
    // APP-owned (non-member) body every INSERT of a `group` edge errors 42501
    // with nothing written (loud, fail CLOSED); a re-point only carries the
    // row's record and reads nothing. Under the migration runner's superuser
    // it keeps working with more authority than intended (083's case), which
    // only this check reports.
    ("epigraph_edges_record_declaration", 260),
    // 263, the person-facing team groups and invitations. The four writes
    // read and write the FORCEd `groups`, `group_memberships` and
    // `group_invitations` and the `group.` audit family through
    // `epigraph_definer_bypass()` (the owner). Under a non-member owner every
    // create, invite, accept and decline is refused by those policies (42501,
    // loud) with nothing written. The two reads go through the same arm:
    // under a non-member owner `epigraph_my_group_invitations` sees no row
    // (quiet, the invitee is shown nothing to accept) and `epigraph_my_groups`
    // reads `groups` filtered to the caller's stamp (fewer groups, never
    // more). The roster grant check reads `team_group_roster_grants`, whose
    // privileges only the maintenance role holds: under a non-member owner it
    // fails 42501 inside both 164 guards, so every person act fails CLOSED
    // (loud) and every other path through the guards is unchanged.
    ("epigraph_person_create_team_group", 263),
    ("epigraph_invite_to_team_group", 263),
    ("epigraph_accept_group_invitation", 263),
    ("epigraph_decline_group_invitation", 263),
    ("epigraph_my_groups", 263),
    ("epigraph_my_group_invitations", 263),
    ("epigraph_team_group_roster_granted", 263),
    // 264 (backlog 9073f0a5), the role-successor restore. It reads the
    // FORCEd `role_agents`, `agent_succession` and `agent_prompt_snapshots`
    // through `epigraph_definer_bypass()` and writes `role_agents` through
    // 166's policies. Under a non-member owner it fails CLOSED and LOUD:
    // the folder read sees no snapshot, so every successor is refused ROL04,
    // and the attach and detach writes are refused by the policies.
    ("epigraph_restore_role_successor", 264),
    // 269, the agent-lookup card's reverse binding read (find_agent /
    // get_agent): the agents whose operator link names an agent. Its read of
    // the FORCEd `operator_links` is admitted by `epigraph_definer_bypass()`
    // (the owner). Under a non-member owner it reads no link: fail CLOSED,
    // fewer humans shown, never more.
    ("epigraph_agents_linked_to_operator", 269),
    // 269, the agent-lookup card's role attachments. Its read of the FORCEd
    // `role_agents` is admitted by `epigraph_definer_bypass()` (the owner).
    // Under a non-member owner it reads no row: fail CLOSED, no attachment
    // shown.
    ("epigraph_disclosed_role_attachments", 269),
    // 273, one group's live explicit roster, answered to a session whose
    // stamp holds the group. Its reads of the FORCEd `group_memberships`,
    // `groups` and `author_binding_clients` are admitted by
    // `epigraph_definer_bypass()` (the owner). Under a non-member owner the
    // member scan is filtered to the caller's own view and a lapse check reads
    // no allowance, so a lapsed allowlisted row may count again: the owner is
    // load-bearing.
    ("epigraph_group_live_roster", 273),
    // 285, an anchored passkey's recorded anchor (the BEFORE INSERT trigger
    // that writes it from the enrollment's act, and the BEFORE UPDATE one
    // that refuses changing it). Its reads of the FORCEd
    // `passkey_enrollments` and `pending_admin_acts` are admitted by
    // `epigraph_definer_bypass()` (the owner). Under a non-member owner it
    // reads no act and records NO anchor: every anchored passkey enrolled
    // then is refused at its first assertion (no live anchor), fail CLOSED.
    ("epigraph_person_authenticators_anchor", 285),
    // 285, the audit of an assertion refused on its passkey's standing. Its
    // reads of the FORCEd `elevation_tickets`, `pending_admin_acts` and
    // `person_authenticators`, and its `platform.` INSERT into
    // `security_events`, are admitted only from a maintenance-owned definer
    // frame. Under a non-member owner it reads no live ticket or act (ELV06 /
    // ELV08, loud: the API answers 500 and the refusal still stands).
    ("epigraph_record_passkey_standing_refusal", 285),
    // 309, the human-identity disclosure predicate. The core reads the FORCEd
    // `operator_links`, `claims` and `group_memberships` through
    // `epigraph_definer_bypass()` (the owner). Under a non-member owner it
    // reads no binding, membership or group claim: a human is named only by
    // its own public claim, self or opt-in (fail CLOSED, fewer names shown).
    // The evidence helper reads `oauth_clients` (no policy) and
    // `human_operators` (granted to maintenance): under a non-member owner
    // without that grant it raises, which fails every read loudly. The two
    // wrappers delegate to the core.
    ("epigraph_is_human_principal", 309),
    ("epigraph_agent_disclosure_for", 309),
    ("epigraph_agent_disclosure", 309),
    ("epigraph_human_named_to_viewer", 309),
    // 310, the self-service profile setter. It reads `oauth_clients` and
    // `human_operators` through 309's evidence helper and writes the
    // principal's own `agents` row, admitted by `epigraph_definer_bypass()`
    // (the owner). Under a non-member owner `agents_self_update` still admits
    // the principal's own row; the helper's EXECUTE is what fails, loudly.
    ("epigraph_set_profile_visibility", 310),
    // 315, the team-only owner of a role's projection edges and the binding
    // trigger that re-owns them. Both read the FORCEd `group_role_bindings`
    // and `groups` and write the FORCEd `edges` (and, through 105's mint, the
    // holder's personal group) through `epigraph_definer_bypass()` (the
    // owner). Under a non-member owner the binding read sees no row, so every
    // edge falls to the holder's personal group (fail CLOSED, narrower), and
    // the edge UPDATE moves nothing (the binding change keeps the old owner:
    // quiet, the stake this entry reports).
    ("epigraph_role_edge_owner", 315),
    ("epigraph_group_role_bindings_reown_role_edges", 315),
    // 318, the re-own of a role's GENUINE projection edges (joined to their
    // `role_assignments` row), called by the binding trigger above and by
    // 318's reconcile pass. Reads the FORCEd `role_assignments` and writes the
    // FORCEd `edges` through `epigraph_definer_bypass()` (the owner). Under a
    // non-member owner the join sees no assignment and nothing is re-owned
    // (quiet: a binding change keeps the old owner, the stake 315's entries
    // already report).
    ("epigraph_reown_role_projection_edges", 318),
    // 345 (backlog 9a9d6850), a promoted hypothesis's factor move from
    // `hypothesis_assessment` to `research_validity` (the application role
    // holds no UPDATE on `factors.frame_id`). Under an owner without UPDATE on
    // `factors` every promotion is refused 42501 (loud, an outage of the
    // promote route). Under a non-member owner that holds it, its reads of the
    // FORCEd `claims` and `frames` are filtered to what the caller reads: the
    // caller writes the claim (checked first), so the status read still sees
    // it, and a frame the caller cannot read answers BPF03 (closed).
    ("epigraph_promote_hypothesis_factors", 345),
    // 422 (backlog 4146768d), a promoted hypothesis's BBA move from
    // `hypothesis_assessment` to `research_validity` (an UPDATE of
    // `frame_id` in place, rows other agents own included). Its reads and
    // its UPDATE of the FORCEd `mass_functions` pass row security through the
    // owner's definer arm; under a non-member owner without it every row is
    // filtered and a promotion silently leaves the BBAs behind. Under an
    // owner without UPDATE on `mass_functions` every promotion is refused
    // 42501 (loud).
    ("epigraph_promote_hypothesis_bbas", 422),
    // 077's group-admin predicate, re-bodied by 346 over 236's bound
    // `epigraph_live_memberships(principal)`. It is the WITH CHECK of 077's
    // `group_memberships_tenancy` and an arm of the privatization plan
    // policies, and 181's re-key mark asks it. Its body reads no table
    // itself: it calls the bound read, a maintenance-owned definer, so its
    // answer does not depend on its own owner's row visibility. Under an
    // owner that may not EXECUTE the bound read every call raises 42501 (every
    // roster write refused: loud, fail-closed). Registered so the pre-flight
    // sees an owner the guarded `OWNER TO` failed to set.
    ("epigraph_is_group_admin", 77),
    // 356 (backlog d7ee64a6), the declared agent scopes record: the audit
    // trigger and the two maintenance verbs. All three write through row
    // security and 123's reserved-prefix policy, whose arms a maintenance or
    // superuser SESSION satisfies whoever owns the body (`epigraph_bypass()`
    // reads session_user), so a non-member owner does not widen who writes.
    // What it costs is the owner's privileges: an owner without INSERT /
    // UPDATE on `agent_scopes` or INSERT on `security_events` refuses every
    // grant and revoke (loud, fail-closed).
    ("epigraph_agent_scopes_audit", 356),
    ("epigraph_agent_scope_grant", 356),
    ("epigraph_agent_scope_revoke", 356),
    // 360 (backlog 6e633456), the host's owner-role question for a role's
    // schedule. Reads the FORCEd `role_agents` and `role_assignments` through
    // `epigraph_definer_bypass()` (the owner). Under a non-member owner both
    // reads see no row, so every identity answers `not_attached`: fail
    // CLOSED (the host skips every owner-role schedule), but with a
    // misleading reason, which this entry reports.
    ("epigraph_role_owner_may_run", 360),
    // 362 (backlog c841b15f), the write-scope re-provision and its reverse.
    // Neither reads a FORCEd table: `oauth_clients` and `refresh_tokens` have
    // no row security, and the `oauth.` audit prefix is admitted by the
    // caller's maintenance SESSION (`epigraph_bypass()` reads session_user)
    // whoever owns the body. What a non-member owner costs is privileges: an
    // owner without UPDATE on either table or INSERT on `security_events`
    // refuses every run (loud, fail-closed).
    ("epigraph_reprovision_write_scopes", 362),
    ("epigraph_reprovision_write_scopes_reverse", 362),
    // 363 (backlog 1b2a760b), an outcome report's stamp from its workflow (or
    // from the reporter's own write group, for a report from a caller without
    // authority over it). Its read of the FORCEd `workflows` is admitted for
    // every writer by `epigraph_definer_bypass()` (the owner). Under a
    // non-member owner it is filtered to what the session reads, so a report
    // on a workflow the session cannot read is refused 23503 instead of
    // 42501: fail CLOSED (loud). 240's stamp, re-stated by 363, keeps its
    // entry above.
    ("epigraph_workflow_outcome_report_inherit_tenancy", 363),
    // 363, the reports-follow-their-workflow re-stamp (AFTER UPDATE of a
    // `workflows` row's pair), 240's follow for plan-tenanted reports. Its
    // UPDATE is admitted by `workflow_outcome_reports_maintenance_update`
    // (`epigraph_bypass()` or `epigraph_definer_bypass()`) and needs the
    // owner's SELECT, UPDATE on the table (363 grants them to
    // `epigraph_maintenance`). Under a non-member owner a re-tenant from any
    // other session matches no report or is refused: fail OPEN (quiet, the
    // narrowed plan's reports keep the old pair) or CLOSED (42501, the
    // re-tenant refused), as for 240's follow.
    ("epigraph_workflow_outcome_reports_follow", 363),
    // 366 (backlog b7354adc), a paper's recorded ingest entry: the walk's
    // recorder and the paper listing's reader. Both read and write the FORCEd
    // `paper_ingest_records` (definer-only policies) and read `papers` and
    // `workflows` through `epigraph_definer_bypass()`, and the reader reads
    // the FORCEd `agent_prompt_snapshots`. Under a non-member owner the
    // recorder's paper read sees only what the owner's tenancy admits and its
    // INSERT is refused by the table's policy (every document ingest fails:
    // loud, fail-closed), and the reader sees no record (every ingest is
    // listed as derived: quiet, the stake that makes the owner a control
    // here).
    ("epigraph_record_paper_ingest", 366),
    ("epigraph_paper_ingest_records", 366),
    // 368 (backlog 67befd57), a workflow's edges re-met when its `workflows`
    // row changes its pair (AFTER UPDATE). Its UPDATE of the FORCEd `edges`
    // is admitted by `epigraph_definer_bypass()` (the owner), and the body
    // refuses to run without it: under a non-member owner every re-tenant of
    // a `workflows` row errors 42501 and rolls back (loud, fail-CLOSED; the
    // privatization batch and `reown-workflows` halt with it). Under the
    // migration runner's superuser it keeps working with more authority than
    // intended (083's case), which only this check reports.
    ("epigraph_workflow_edges_follow", 368),
    // 370 (backlogs 30ef13a8, f363aea6), the declared agent scope check and
    // its principal-bound wrapper. The check reads the FORCEd `agent_scopes`
    // through `epigraph_definer_bypass()` (the owner): under a non-member
    // owner it sees no row, so once armed every agent write is refused AGS01
    // (fail CLOSED, loud). Disarmed it reads only the switch and returns.
    ("epigraph_require_agent_scope", 370),
    ("epigraph_require_session_agent_scope", 370),
    // 371 (backlog 44146638), the agent identity links: the shared admin gate,
    // the link and unlink verbs and the live-link reader. All four read the
    // FORCEd `agent_identity_links` (and the gate the FORCEd
    // `role_assignments`, the verbs the FORCEd `edges`) through
    // `epigraph_definer_bypass()` (the owner). Under a non-member owner the
    // gate finds no assignment and refuses AIL01, the verbs' writes meet the
    // privileged policies and are refused, and the reader returns no link:
    // fail CLOSED (no link is made, and every card reads as unlinked), quiet
    // for the reader, which this entry reports.
    ("epigraph_agent_identity_link_admin", 371),
    ("epigraph_link_agent_identity", 371),
    ("epigraph_unlink_agent_identity", 371),
    ("epigraph_agent_identity_links_of", 371),
    // 375 (backlog ccb47d69), the claims embedding outbox: a deferred trigger
    // function that, at a claim's COMMIT, re-reads the FORCEd `claims` row and
    // inserts one `embedding_generation` row into `jobs`, both through
    // `epigraph_definer_bypass()` (the owner; 119's `jobs_app` admits nothing
    // else). Under a non-superuser non-member owner the job insert is refused
    // 42501 at COMMIT, so every claim write fails (loud, an outage of every
    // write path), which this entry reports before it happens.
    ("epigraph_enqueue_claim_embedding", 375),
    // 376 (backlog 8173292a), the operator's audited paper key correction and
    // unresolved mark. Their reads and UPDATE of the FORCEd `papers` are
    // admitted by `epigraph_definer_bypass()` (the owner) or by the caller's
    // maintenance SESSION (`epigraph_bypass()` reads session_user). What a
    // non-member owner costs is privileges: an owner without INSERT on
    // `paper_correction_audit` refuses every call 42501 and the key UPDATE
    // rolls back with it (loud, fail-closed). Under the migration runner's
    // superuser both keep working with more authority than intended.
    ("epigraph_correct_paper_doi", 376),
    ("epigraph_mark_paper_key_unresolved", 376),
    // 376 (backlog 3be6b9f1), the operator's audited title and journal
    // correction: the same reads, the same audit INSERT, the same stake
    // (fail-closed under a non-member owner).
    ("epigraph_correct_paper_metadata", 376),
    // 379 (backlog 7200fafd), the existence-only decomposition probe
    // `decompose_claims --as-agent` asks for a parent its session writes. Its
    // read of the FORCEd `edges` is admitted whatever the edge's visibility
    // by `epigraph_definer_bypass()` (the owner). Under a non-member owner it
    // is filtered to the edges the session sees, so it answers what the
    // row-security probe already answered and a hidden decomposition is
    // missed again: fail OPEN (quiet, the parent is decomposed twice).
    ("epigraph_decomposition_exists", 379),
    // 386 (backlog d67397eb), the belief recompute queue's enqueue triggers on
    // `mass_functions` and `edges`. Each writes the queue, on which the
    // application role holds no privilege, through its owner's grants. Under
    // a non-superuser owner without them every BBA and edge write is refused
    // 42501 (loud, an outage of every belief write path); under the migration
    // runner's superuser they keep working with more authority than intended.
    ("epigraph_enqueue_belief_recompute_bbas", 386),
    ("epigraph_enqueue_belief_recompute_edges", 386),
    // 387 (backlog 904b99cb, e4dda9cb), an anchored enrollment's pending
    // credential. The reader, the two writers and the admission read and
    // write the FORCEd `passkey_enrollments`, `pending_admin_acts` and
    // `person_authenticators`, and the admission writes a `platform.` row,
    // all admitted only from a maintenance-owned definer frame. Under a
    // non-member owner the reader answers no row (every anchor confirmation
    // answers that nothing is pending: fail CLOSED, nothing admitted) and the
    // writers and the admission update or read no enrollment (ELV04, loud).
    // The two BEFORE INSERT guards read no enrollment: the birth guard is a
    // shape check and still holds; the pending-credential insert guard lets a
    // direct insert through (quiet; only a maintenance or definer frame
    // inserts there).
    ("epigraph_enrollment_pending", 387),
    ("epigraph_set_passkey_enrollment_pending", 387),
    ("epigraph_set_enrollment_anchor_challenge", 387),
    ("epigraph_admit_pending_passkey_enrollment", 387),
    ("epigraph_passkey_enrollments_guard_insert_pending", 387),
    ("epigraph_person_authenticators_guard_insert_pending", 387),
    // 392 (backlog bc68d4f8), an operated agent's inherited team writer
    // grant: the team groups in which the session principal's live human
    // operator holds a direct writer or admin membership. Its reads of the
    // FORCEd `group_memberships` and `groups` are filtered under a non-member
    // owner, so it answers "no team" and the operator-team policies admit
    // nothing: an operated agent's evidence, label and edge writes on its
    // human's team claims are refused again, as before 392 (fail CLOSED, loud
    // for the write). The owner is load-bearing.
    ("epigraph_session_operator_teams", 392),
    // 393 (backlog 408e1f7a), the per-viewer theme-centroid test the recall
    // theme leg and both diverse shortlists apply. Its count of a theme's
    // members reads the FORCEd `claims` through `epigraph_definer_bypass()`
    // (the owner), so the total includes the members the session cannot
    // read. Under a non-member owner the total is filtered to what the session
    // reads, every theme with a readable member looks fully readable, and the
    // centroid is served again to a caller who reads a minority of the
    // members: fail OPEN (quiet), which this entry reports.
    ("epigraph_theme_centroid_servable", 393),
    // 396 (backlog c83619e4), a person narrows their own claims. The act
    // locks and updates the FORCEd `claims` and `edges`, reads the FORCEd
    // `security_events` (the window's audit row) and writes its own
    // `claim.narrowed` row past 396's restrictive policy, all admitted only
    // from a maintenance-owned definer frame; the three helpers read the
    // FORCEd `group_memberships`, `operator_links`, `group_role_bindings`
    // and the claim-derived tables the same way. Under a non-member owner the
    // window's audit row is not seen (only `readers_losing = 0` admits:
    // closed), the membership reads see only the caller's own rows (fewer
    // readers counted: a narrowing that drops a reader could be admitted,
    // OPEN), and the audit INSERT is refused by the restrictive policy (every
    // narrowing fails, loud).
    ("epigraph_reads_group", 396),
    ("epigraph_narrowing_readers_losing", 396),
    ("epigraph_narrowing_built_on", 396),
    ("epigraph_narrow_claims", 396),
    // 524 (backlogs 159c1462, b40a1dfc), a workflow's rows move with a share
    // and come back. Both read and lock the FORCEd `workflows` and `claims`,
    // update `workflows` past 183's immutability guards, and write an audit
    // row past 524's restrictive policy, all admitted only from a
    // maintenance-owned definer frame. Under a non-member owner the UPDATE is
    // refused (loud); the plan and reader checks before it would see only the
    // caller's own rows.
    ("epigraph_share_workflow_rows", 524),
    ("epigraph_return_workflow_rows", 524),
    // 568, a person publishes a workflow's rows with its claims. As the two
    // above: it locks and updates the FORCEd `workflows` and `edges` and writes
    // an audit row past 568's restrictive policy. Under a non-member owner the
    // UPDATE is refused (loud); the plan check before it would see only the
    // caller's own rows.
    ("epigraph_publicize_workflow_rows", 568),
    // 404 (backlog 8773a687), the frame-tier enqueue trigger on `frames`: it
    // reads `mass_functions` and `claims` (FORCEd; admitted whatever the
    // row's tenancy by `epigraph_definer_bypass()`, the owner) and writes the
    // queue, on which the application role holds no privilege. Under a
    // non-superuser owner without the maintenance grants every write of a
    // frame's belief tier is refused 42501 (loud); under a non-member owner
    // with them it reads only the rows the writer's session sees and queues
    // a subset of the frame's claims (quiet: the rest keep a stale cache, and
    // `epigraph-operator frame-belief-profile` refuses the write).
    ("epigraph_enqueue_belief_recompute_frame", 404),
    // 406: the narrowing guard's count of what references a paper from
    // outside its new owner group. Under a non-member owner it counts only
    // the rows the re-tenanting session reads, so it can under-count and
    // ADMIT a narrowing (fail OPEN on a privileged re-tenant only; an
    // application session is refused by 246's guards before it is reached).
    ("epigraph_paper_foreign_references", 406),
    // 406: a paper's edges re-met on its re-tenant (368's rule). Under a
    // non-member owner its UPDATE of `edges` would see only the rows the
    // re-tenanting session reads, so it refuses (42501, loud) unless its
    // owner reads every row.
    ("epigraph_paper_edges_follow", 406),
    // 406: the widening acts' paper step. Under a non-member owner its reads
    // and writes of `papers` and `edges` are RLS-filtered: it misses a
    // candidate paper (fail CLOSED: the paper stays private) or refuses the
    // act (42501, loud).
    ("epigraph_widen_act_papers", 406),
    // 406: the merged-paper redirect. Under a non-member owner it reads only
    // what `paper_merges`' privileges let the owner read (none for a
    // non-maintenance owner: 42501, loud) and the session's papers (fail
    // CLOSED: an old id resolves to nothing).
    ("epigraph_paper_merged_into", 406),
    // 406: the merge revert. Under a non-member owner its writes of `papers`
    // and `edges` are RLS-filtered: it refuses (PTM05) or leaves edges
    // unmoved, counted in its report (loud).
    ("epigraph_revert_paper_merge", 406),
    // 476: the widening acts' author step. Under a non-member owner its reads
    // of `agents` and `edges` are RLS-filtered: it misses a candidate (fail
    // CLOSED: the author node stays private) or refuses the act (42501, loud).
    ("epigraph_widen_act_authors", 476),
    // 476: the merged-author redirect. Under a non-maintenance owner it holds
    // no privilege on `agent_merges` (42501, loud); under one that does and
    // is not a member it reads only the session's agents (fail CLOSED: an old
    // id resolves to nothing).
    ("epigraph_agent_merged_into", 476),
    // 476: the operator's named merge and the merge revert. Under a
    // non-member owner their writes of `agents` and `edges` are RLS-filtered:
    // they refuse, or leave edges unmoved, counted in their report (loud).
    ("epigraph_merge_authors", 476),
    ("epigraph_revert_agent_merge", 476),
    // 417 (backlog d24e7189), the factor mint 217's edge trigger now calls
    // and the trigger that mints a factor when a candidate edge or endpoint is
    // committed. Both write `factors`, on which the application role holds no
    // INSERT, as their owner, and read the FORCEd `edges` and `claims`. Under
    // a non-member owner without the `factors` grant the mint fails LOUD
    // (every claim-claim edge INSERT, and every candidate commit with a live
    // edge, refused 42501, as 217's entry says of the mint it moved here);
    // under one that holds the grant its `claims` and `edges` reads are
    // RLS-filtered, so a commit misses an edge or an endpoint the owner cannot
    // see and its factor is never minted: fail OPEN on belief propagation
    // (quiet), which only this entry reports.
    ("epigraph_mint_edge_factor", 417),
    ("epigraph_mint_factors_on_candidate_commit", 417),
    // 420 (backlog 19eebcc5), the per-space vector store's row guard and its
    // two commit-time checks. Each reads the FORCEd `claims`,
    // `claim_encryption` and `claim_embeddings` through
    // `epigraph_definer_bypass()` (the owner). Under a non-member owner the
    // guard does not find a claim the writing session cannot read and admits
    // its vector unchecked (a sealed or retired claim gains a vector), and the
    // two checks see only the rows the retiring or sealing session reads, so a
    // retirement or a seal commits with another group's vector row left
    // behind: fail OPEN (quiet), which only this entry reports.
    ("epigraph_claim_embedding_guard", 420),
    ("epigraph_retired_claim_has_no_embeddings", 420),
    ("epigraph_sealed_claim_has_no_embeddings", 420),
    // 421 (backlog 95c3f4fc), a provenance row's tenancy. The record lookup
    // reads the FORCEd `claims`, `evidence`, `reasoning_traces`, `frames`,
    // `edges` and `agents` through `epigraph_definer_bypass()` (the owner).
    // Under a non-member owner it does not find a record the writing session
    // cannot read, so the stamp classifies that row an orphan and the INSERT
    // policy refuses it: fail CLOSED (the route logs a warning and records
    // nothing). The stamp calls the lookup, whose EXECUTE is revoked from
    // PUBLIC, so under an owner without it every provenance INSERT is refused
    // 42501 (loud). The follow re-stamps a re-tenanted record's rows, admitted
    // by `provenance_log_maintenance_update`; under a non-member owner it
    // matches no row and raises nothing: fail OPEN (quiet), the narrowed
    // record's provenance keeps the old pair and stays readable to its old
    // readers. Only the operator CLIs' `tables::RunsFollow` check notices.
    ("epigraph_provenance_record_tenancy", 421),
    ("epigraph_provenance_log_inherit_tenancy", 421),
    ("epigraph_provenance_log_follow", 421),
    // 457 (backlog 4e88eb1c), the pair a payload row was written under. It
    // INSERTs into `provenance_log_written_tenancy`, whose only grants are
    // `epigraph_maintenance`'s. Under an owner without them every INSERT of a
    // provenance row with a payload is refused 42501 (loud). 421's follow,
    // re-stated by 457, reads the table under the same owner.
    ("epigraph_provenance_log_record_written_tenancy", 457),
    // 486 (backlog 8c1cd095), the restatement log's recorder on `edges`. It
    // reads both ends in the FORCEd `claims` through
    // `epigraph_definer_bypass()` (the owner) and INSERTs into
    // `public_restatement_log`, whose only grants are `epigraph_maintenance`'s.
    // Under any other owner a link is written as before and has no row, with
    // at most a server-log line (quiet, by design: it refuses nothing). Only
    // this entry reports it.
    ("epigraph_edges_record_public_restatement", 486),
    // 423 (backlog 16f30831), the external-identity crosswalk's sync trigger
    // on `claims`, `edges` and `papers`. It DELETEs and INSERTs rows of the
    // FORCEd `external_identifiers`, whose only write policy admits
    // `epigraph_bypass()` or `epigraph_definer_bypass()` (the owner). Under a
    // non-member owner, or one without INSERT on the table, every write of a
    // record that declares `properties.external` (an import, a supersession
    // of such a record) is refused 42501: fail CLOSED (loud). On 423's body
    // its DELETE matched no row and raised nothing, so a record deleted (or
    // updated to declare no identity) under such an owner left its crosswalk
    // rows behind, holding the identity's key in that owner group. Since 429
    // (backlog 8d65c171) the body refuses 42501 first, naming its owner,
    // whenever row security applies to the owner and neither bypass helper
    // admits the session, so the DELETE, the declaration-dropping UPDATE and
    // every write fail CLOSED (loud). A BYPASSRLS non-member owner is not
    // refused: row security never hides the rows from it, so it keeps the
    // crosswalk correct, with more authority than intended (only this entry
    // reports it).
    ("epigraph_sync_external_identifiers", 423),
    // 424 (backlog 510d3fe3), the attestor's read of the prompt frame stored
    // under a key it names. It reads the FORCEd `agent_prompt_blobs` through
    // `epigraph_definer_bypass()` (the owner). Under a non-member owner it
    // sees no blob and answers NULL, so the repository writer sends its own
    // frame marked `frames_reconciled` and the registration refuses AID11 on
    // every key that already holds a different frame: fail CLOSED (loud), but
    // with a misleading "read it again" reason, which this entry reports.
    ("epigraph_agent_prompt_stored_frame", 424),
    // 426 (backlog 75d6dd3c), an experiment's stamp from its hypothesis claim
    // and a result's from its experiment. Their reads of the FORCEd `claims`
    // and `experiments` are admitted for every writer by
    // `epigraph_definer_bypass()` (the owner). Under a non-member owner they
    // are filtered to what the session itself reads, so a row on a parent the
    // session cannot read is refused 23503 instead of 42501: fail CLOSED
    // (loud).
    ("epigraph_experiment_inherit_tenancy", 426),
    ("epigraph_experiment_result_inherit_tenancy", 426),
    // 426, the experiments-follow-their-hypothesis and
    // results-follow-their-experiment re-stamps (AFTER UPDATE of the parent's
    // pair). Their UPDATEs are admitted by the tables' row policy through
    // `epigraph_bypass()` (a maintenance session's re-tenant follows under any
    // owner) or `epigraph_definer_bypass()` (the owner). Under a non-member
    // owner a re-tenant made from any other session (a maintenance-owned
    // definer the application calls, for one) matches no row and raises
    // nothing: fail OPEN (quiet). The narrowed hypothesis's experiments keep
    // the old pair and stay readable to its old readers; only the operator
    // CLIs' `tables::RunsFollow` check would notice.
    ("epigraph_claim_experiments_follow", 426),
    ("epigraph_experiment_results_follow", 426),
    // 472 (backlog 75d6dd3c), the pair an analysis's concluded claims decide,
    // its INSERT stamp and its follow of a re-tenanted claim. They read the
    // FORCEd `claims`, `groups` and `analyses` through
    // `epigraph_definer_bypass()` (the owner). Under a non-member owner the
    // stamp refuses 23503 a conclusion the session cannot read: fail CLOSED
    // (loud). The follow, on a re-tenant from a session without a bypass,
    // matches no row and raises nothing: fail OPEN (quiet), and the write-up of
    // a narrowed conclusion stays readable to its old readers.
    ("epigraph_analysis_conclusion_tenancy", 472),
    ("epigraph_analysis_inherit_tenancy", 472),
    ("epigraph_claim_analyses_follow", 472),
    // 479, the claim lock an attach on a claim of the session's own groups
    // takes, the claims a share locks, and their lock. All read the FORCEd `claims`
    // through `epigraph_definer_bypass()` (the owner). Under a non-member owner
    // the first still finds and locks what the session may read and write; the
    // others do not name, and so do not lock, the claims of other groups at the
    // far end of an edge: fail OPEN (quiet).
    ("epigraph_lock_writable_claim_for_attach", 479),
    ("epigraph_share_lock_set", 479),
    ("epigraph_lock_claims_for_share", 479),
    // 484, the same lock for an attach on a claim of a team the session's
    // operator writes (392). Under a non-member owner it still finds and locks
    // what the session may read and update.
    ("epigraph_lock_operator_claim_for_attach", 484),
    // 449 (backlog 770e32e0), the per-space evidence vector store's row guard,
    // its commit-time seal check, its stamp and its follow. Each reads or
    // writes the FORCEd `evidence`, `evidence_encryption` and
    // `evidence_embeddings` through `epigraph_definer_bypass()` (the owner).
    // Under a non-member owner the stamp does not find evidence the writing
    // session cannot read, so that INSERT is refused 23503: fail CLOSED
    // (loud). The rest fail OPEN (quiet): the guard misses a ciphertext row
    // the session cannot read and admits a vector on sealed evidence, the
    // seal check misses vector rows the sealing session cannot read, and the
    // follow matches only rows its session may write, so narrowed evidence's
    // vectors can keep the old pair. Only this entry, and for the follow
    // `tables::RunsFollow`, reports them.
    ("epigraph_evidence_embedding_guard", 449),
    ("epigraph_sealed_evidence_has_no_embeddings", 449),
    ("epigraph_evidence_embedding_inherit_tenancy", 449),
    ("epigraph_evidence_embeddings_follow", 449),
    // 431 (backlog 2e2c3ec3), the team-scoped authority read and its reader
    // registry. The read is the control: under a non-member owner its reads of
    // the FORCEd `operator_links` and membership tables are filtered, so a
    // linked reader would be admitted (fail OPEN on the reader arm) and every
    // member would answer `none` (fail CLOSED on the answer); its
    // `team_authority.` audit INSERT is refused by 431's restrictive policy, so
    // in practice every call fails loudly.
    ("epigraph_team_authority", 431),
    // The insert guard reads `operator_links` the same way: under a non-member
    // owner a linked agent would be registered (fail OPEN at write; the read
    // re-checks it).
    ("epigraph_team_authority_readers_guard_insert", 431),
    ("epigraph_team_authority_readers_guard_update", 431),
    // Reads nothing; registered so the re-own ratchet sees every 431 definer.
    ("epigraph_team_authority_readers_refuse_delete", 431),
    // Its `platform.` INSERT is refused under a non-member owner (123's
    // policy): every registration and revoke fails CLOSED (loud).
    ("epigraph_team_authority_readers_audit", 431),
    // The two maintenance definers meet the table's grants and the audit.
    ("epigraph_register_team_authority_reader", 431),
    ("epigraph_revoke_team_authority_reader", 431),
    // 439 (backlog 96c04e99), the recorder of a claims:admin borrow. It reads
    // the FORCEd `system_agents` and `oauth_clients` and writes the FORCEd
    // `admin_borrow_acts` and `security_events` through
    // `epigraph_definer_bypass()` (the owner). Under a non-member owner it
    // finds no registered 'mcp-server' agent and refuses ABR02, or its writes
    // are refused 42501, so every MCP claims:admin borrow (supersede,
    // mark_duplicate, retract, consolidate) is refused and writes nothing:
    // fail CLOSED (loud), but with a misleading "register the server agent"
    // reason, which this entry reports.
    ("epigraph_record_admin_borrow", 439),
    // 440 (backlog 96c04e99), the reader of that record. It reads the FORCEd
    // `admin_borrow_acts` through `epigraph_definer_bypass()` (the owner).
    // Under a non-member owner it finds no row and answers NULL: a borrowed
    // supersede is refused AUT02 (loud), but a borrowed retraction or dedup
    // SILENTLY records the lending server agent as `claims.retired_by`, which
    // this entry reports.
    ("epigraph_admin_borrow_caller", 440),
    // 446, the audit of a reopened retired claim. Its
    // `claim.reopen.transitional` INSERT is admitted by 446's restrictive
    // policy through `epigraph_definer_bypass()` (the owner). Under a
    // non-member owner it is refused on every session but a maintenance one,
    // so each reopen of a retired claim that carries a record (the workflow
    // revival, for one) fails CLOSED (loud, 42501).
    ("epigraph_claims_reopen_audit", 446),
    // 450, 086's function for `edges`: what the event list and the webhook
    // fan-out classify an event's edges by. Under a non-member owner it is
    // RLS-filtered and returns FEWER rows with no error, so an event naming a
    // private edge in a field other than an `edge.*` event's own `edge_id` is
    // delivered: fail OPEN (quiet), which only this entry reports.
    ("epigraph_edge_tenancy_by_ids", 450),
    // 450, the declared-edge guard. It calls `epigraph_edge_declared_meet`,
    // revoked from PUBLIC: under a non-member owner every UPDATE that changes
    // a declared edge's tenancy is refused 42501 (loud, fail CLOSED).
    ("epigraph_edges_declared_guard", 450),
    // 452 (backlog f5b980b5), the readable-set epochs (197's and 210's bumps
    // before it). These are the only writers of the FORCEd
    // `readable_set_epochs` (the application role holds SELECT only). Under an
    // owner without the epochs grant (the application role) every claims,
    // edges or evidence UPDATE that changes a row's signature (a share, a
    // publicize, a narrowing, a re-tenant) fails LOUD with 42501, an outage of
    // those writes; so does a trigger whose owner cannot EXECUTE the bump (452
    // revokes it from PUBLIC). Under a non-member owner that holds the grant
    // the definer bypass is false: the bump's `groups` join is filtered to the
    // session's read set, so a departure from a group the session cannot read
    // bumps nothing and an aggregate built from that group's rows keeps being
    // served as current with a row its viewers lost (fails OPEN, silently); a
    // readable group the session cannot write is refused by the epochs WITH
    // CHECK (loud). The narrowing bump writes only the public row, which that
    // WITH CHECK then refuses (loud).
    ("epigraph_readable_set_narrowed", 452),
    ("epigraph_readable_set_bump", 452),
    ("epigraph_readable_set_shifted", 452),
    ("epigraph_readable_set_shifted_row", 452),
    // 459 (backlog e869518f), the deferred check that a prompt snapshot is
    // committed with the parts its key names. It reads the FORCEd
    // `agent_prompt_snapshot_parts`; under a non-member owner it sees no part,
    // so every registration that stores one is refused 55000 at commit: fail
    // CLOSED (loud).
    ("epigraph_agent_prompt_snapshot_has_its_parts", 459),
    // 470: ends the hold of a declared edge when its endpoint's tenancy makes
    // room. Under a non-member owner it is RLS-filtered: the hold outlives its
    // cause, so the edge stays unreadable (quiet, fail CLOSED).
    ("epigraph_declared_edges_follow", 470),
    // 475: why an agent is a principal. Under a non-member owner it would see
    // only the rows the re-tenanting session reads and could ADMIT a principal
    // (fail OPEN on a privileged re-tenant only), so it refuses (42501, loud)
    // unless its owner reads every row.
    ("epigraph_agent_principal_reason", 475),
    // 475: the author narrowing guard's count of what names a node from
    // outside its new group; the same refusal, for the same reason.
    ("epigraph_agent_foreign_references", 475),
    // 475: an author node's edges re-met on its re-tenant (406's rule); it
    // refuses (42501, loud) rather than run RLS-filtered.
    ("epigraph_agent_edges_follow", 475),
    // 477 (backlog a4bfb534), the guard on evidence under a sealed claim. Like
    // 212's pair it reads the FORCEd `claim_encryption` and
    // `evidence_encryption`: under a non-member owner a claim whose ciphertext
    // the owner cannot see reads as unsealed and the row is admitted with no
    // error (fails OPEN, silently). The owner is the control here.
    ("epigraph_evidence_under_seal_guard", 477),
    // Its pair on `claims` also reads the FORCEd `evidence`: under a non-member
    // owner the row it looks for reads as absent and the move is admitted with
    // no error (fails OPEN, silently).
    ("epigraph_sealed_claim_owner_guard", 477),
    // 480: 375's outbox for a claim an UPDATE makes embeddable again. Under a
    // non-superuser non-member owner the job insert is refused 42501 at COMMIT,
    // so the write that brought the claim back fails (loud).
    ("epigraph_enqueue_claim_embedding_on_return", 480),
    // 488: when a community membership ends, deletes the community's stored
    // scoped beliefs that counted the perspective. It reads the FORCEd
    // `mass_functions` and deletes from the FORCEd `ds_combined_beliefs`: under
    // a non-member owner it sees no other group's rows, deletes nothing and
    // raises nothing (fails OPEN, silently: the stale community belief stays).
    ("epigraph_community_member_clear_folds", 488),
    // 504: the instance count behind the `epigraph_groups_reseal_required`
    // gauge. It answers only in a frame that reads every row of the FORCEd
    // `groups`; under a non-member owner it returns NULL and the gauge shows
    // -1, not measured (no request is affected).
    ("epigraph_groups_reseal_overdue", 504),
    // 544: makes a change of a row's owner or visibility wait for the links
    // being written to that row. Under a non-member owner the row can be hidden
    // from it by row security: it locks nothing and raises nothing (fails OPEN,
    // silently: such a link can keep the audience its end had before).
    ("epigraph_audience_change_waits_for_links", 544),
    // 545: locks the plan rows the session reads for a share, a take-back or a
    // privatization batch, as 237's lock does for a plan edit. Refuses an elevated
    // session (WFO01); returns nothing.
    ("epigraph_lock_workflows_for_audience_change", 545),
    // 545: the links a take-back judges by, read before it waits. Refuses
    // (42501, loud) unless its owner reads every row.
    ("epigraph_links_before_take_back", 545),
    // 545: 396's built-on question with those links given. Under a non-member
    // owner it sees only the rows the caller reads and can answer "not built
    // on" (fail OPEN, quiet), as `epigraph_narrowing_built_on` above.
    ("epigraph_take_back_built_on", 545),
    // 538: the two answers about the whole FORCEd event log. Under a non-member
    // owner both read only the rows about no private claim or edge, with no
    // error: the latest version comes out too low, so the snapshot route refuses
    // a version that exists, and an `after` page counts its scan budget over
    // those rows alone, so one request may scan far more than the budget. No
    // row is disclosed or skipped (quiet, fail CLOSED), which only these entries
    // report.
    ("epigraph_events_latest_version", 538),
    ("epigraph_event_log_bounds", 538),
    // 542: stores a match candidate without the verifier's words when a claim of
    // the pair is sealed. It reads the FORCEd `claim_encryption`: under a
    // non-member owner a claim whose ciphertext the owner cannot see reads as
    // unsealed and the words are stored with no error (fails OPEN, silently). The
    // owner is the control here.
    ("epigraph_match_candidate_sealed_words", 542),
    // 546: whether a publish may make a link public for the group of its source.
    // It reads the FORCEd `group_memberships` and `groups`: under a non-member
    // owner it finds no writer and leaves the link private with no error (fails
    // CLOSED, silently; the source team's own links then stay private).
    ("epigraph_edges_source_link_hold", 546),
    // 555: which claims feeding others an act has yet to follow up. It reads the
    // FORCEd `security_events`: under a non-member owner an application session's
    // publicize or share is told only of its caller's own acts, with no error, and
    // refolds from what the other claims gave before (fails OPEN, silently; a
    // maintenance session still gets the whole answer). The owner is the control
    // here. `widening_feeders_555.rs` runs it under such an owner.
    ("epigraph_unfollowed_feeders", 555),
    // 556: an instance admin corrects an ingested author's name. It reads the
    // FORCEd `role_assignments`, `edges` and `agents` and updates `agents`
    // through `epigraph_definer_bypass()` (the owner): under a non-member owner
    // it finds no assignment and refuses AIL01 (fail CLOSED, nothing changes).
    ("epigraph_correct_author_name", 556),
];

/// Registered definers that a LATER migration re-owns from
/// `epigraph_maintenance` to a dedicated NOLOGIN role that is itself a member
/// of `epigraph_maintenance` (so [`verify_definer_ownership`]'s predicate
/// still holds for them) and must be owned by EXACTLY that role at head:
/// `(function, owner role, migration)`. [`verify_dedicated_definer_owners`]
/// reports one that the migration could not re-own.
const DEDICATED_OWNER_DEFINERS: &[(&str, &str, i64)] = &[
    // 257 (backlog 9cec11f7): the retire verb runs as a role no login can act
    // as, and only that role holds UPDATE (retired) on `operator_links`, so a
    // maintenance login cannot retire a link directly and the table guard can
    // tell the verb from any other statement. Left with `epigraph_maintenance`
    // (257 could not create the role or re-own the verb; it NOTICEs and keeps
    // 191's grants) the verb still works, but a maintenance login can retire a
    // link directly, unserialised and with a forgeable audit `via` / reason:
    // fail OPEN, which only this check reports.
    (
        "epigraph_retire_operator_link",
        "epigraph_operator_link_retirer",
        257,
    ),
];

/// [`DEDICATED_OWNER_DEFINERS`] against the catalog. Returns the number of
/// failing checks.
///
/// Whether the re-owning migration has run is read from the catalog, not from
/// `_sqlx_migrations` (as [`applicable_definer_functions`]): 257 re-bodies
/// `epigraph_operator_links_retire_only` to name its owner role, so a body
/// that names the role is 257's. A database without it is NOTEd as unchecked.
async fn verify_dedicated_definer_owners(pool: &PgPool) -> anyhow::Result<usize> {
    let mut failures = 0usize;
    for (name, role, version) in DEDICATED_OWNER_DEFINERS {
        let applied: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_proc p
                              JOIN pg_namespace n ON n.oid = p.pronamespace
                             WHERE n.nspname = 'public'
                               AND p.proname = 'epigraph_operator_links_retire_only'
                               AND strpos(p.prosrc, $1) > 0)",
        )
        .bind(role)
        .fetch_one(pool)
        .await?;
        if !applied {
            eprintln!(
                "NOTE: skipping the dedicated-owner check for public.{name}: migration \
                 {version}, which re-owns it to {role}, has not been applied. Until it is, \
                 this check is UNCHECKED, not passing."
            );
            continue;
        }
        let owners: Vec<String> = sqlx::query_scalar(
            "SELECT pg_get_userbyid(p.proowner)::text
               FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
              WHERE n.nspname = 'public' AND p.proname = $1
              ORDER BY p.oid",
        )
        .bind(name)
        .fetch_all(pool)
        .await?;
        if owners.is_empty() || owners.iter().any(|o| o != role) {
            failures += 1;
            eprintln!(
                "FAIL: public.{name} is owned by {owners:?}, not '{role}'. Migration {version} \
                 only NOTICEs when the migrating login cannot create that role, grant it \
                 '{MAINTENANCE_ROLE}', or re-own the function (it must be a superuser), and then \
                 keeps the previous owner and grants: the control is OFF. Provision the role \
                 (NOLOGIN, a member of '{MAINTENANCE_ROLE}' only) and re-run migration \
                 {version}'s last DO block as a superuser."
            );
        }
    }
    Ok(failures)
}

/// The role migration 257 re-owns the operator-link retire verb to.
const OPERATOR_LINK_RETIRER_ROLE: &str = "epigraph_operator_link_retirer";

/// Every way a non-superuser can act as `$1` (a role oid), or make itself
/// able to: migration 257's isolation check, the same predicate. `MEMBER`
/// counts any membership, direct or indirect, whatever its INHERIT / SET /
/// ADMIN options (on PostgreSQL 16 an ADMIN-only grant confers neither USAGE
/// nor SET, but its holder can grant the role to itself); an ADMIN OPTION row
/// is named on its own; and a CREATEROLE login can administer roles. One
/// text per fault.
const RETIRER_ISOLATION_FAULTS_SQL: &str = "\
    SELECT r.rolname::text || ' is a member of the role' \
      FROM pg_roles r \
     WHERE r.oid <> $1 AND NOT r.rolsuper AND pg_has_role(r.oid, $1, 'MEMBER') \
    UNION ALL \
    SELECT r.rolname::text || ' holds ADMIN OPTION on the role' \
      FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member \
     WHERE m.roleid = $1 AND m.admin_option AND NOT r.rolsuper \
    UNION ALL \
    SELECT r.rolname::text || ' is CREATEROLE' \
      FROM pg_roles r \
     WHERE r.rolcreaterole AND NOT r.rolsuper AND r.oid <> $1 \
    ORDER BY 1";

/// Migration 257's role isolation, re-checked against the LIVE catalog (backlog
/// 9cec11f7): only the retire verb may run as
/// [`OPERATOR_LINK_RETIRER_ROLE`], which alone holds UPDATE (retired) on
/// `operator_links`. 257 refuses to apply over a role that is not isolated,
/// but a grant made after it (a hand `GRANT ... WITH ADMIN OPTION`, a new
/// CREATEROLE login) would silently reopen the direct, unserialised retire
/// with a forgeable audit; this reports it. Returns the number of failing
/// checks (one per fault). On a `&mut PgConnection` so a test can stage a
/// grant in a transaction it never commits (roles are cluster-wide).
async fn verify_operator_link_retirer_isolation(
    conn: &mut sqlx::PgConnection,
) -> anyhow::Result<usize> {
    let role: Option<sqlx::postgres::types::Oid> =
        sqlx::query_scalar("SELECT oid FROM pg_roles WHERE rolname = $1")
            .bind(OPERATOR_LINK_RETIRER_ROLE)
            .fetch_optional(&mut *conn)
            .await?;
    let Some(role) = role else {
        // Before 257, or a cluster where it could not create the role:
        // `verify_dedicated_definer_owners` reports the latter.
        return Ok(0);
    };
    let faults: Vec<String> = sqlx::query_scalar(RETIRER_ISOLATION_FAULTS_SQL)
        .bind(role)
        .fetch_all(&mut *conn)
        .await?;
    for fault in &faults {
        eprintln!(
            "FAIL: '{OPERATOR_LINK_RETIRER_ROLE}' (migration 257) is not isolated: {fault}. Only \
             the operator-link retire verb may run as that role, which alone holds UPDATE (retired) on \
             operator_links; a non-superuser that can act as it, or grant it to itself, can \
             retire a link directly, unserialised and with a forgeable audit. Revoke the grant \
             or the attribute. A cluster with no superuser (a managed service whose admin login \
             is CREATEROLE) cannot hold this control: see docs/deploy.md, migration 257."
        );
    }
    Ok(faults.len())
}

/// Migration 410's checks on the owner role ITSELF (bound to its oid): a
/// privileged attribute (a LOGIN role can be logged into and delete frames
/// with no custodian and no audit row), or a membership other than
/// `epigraph_maintenance` (the definer would run with that role's rights).
/// [`RETIRER_ISOLATION_FAULTS_SQL`] covers who can act AS the role.
const FRAME_PURGER_SELF_FAULTS_SQL: &str = "\
    SELECT 'it ' || f FROM pg_roles r, \
           LATERAL unnest(ARRAY[ \
               CASE WHEN r.rolcanlogin THEN 'can LOGIN' END, \
               CASE WHEN r.rolsuper THEN 'is SUPERUSER' END, \
               CASE WHEN r.rolbypassrls THEN 'is BYPASSRLS' END, \
               CASE WHEN r.rolcreaterole THEN 'is CREATEROLE' END, \
               CASE WHEN r.rolcreatedb THEN 'is CREATEDB' END, \
               CASE WHEN r.rolreplication THEN 'is REPLICATION' END]) AS f \
     WHERE r.oid = $1 AND f IS NOT NULL \
    UNION ALL \
    SELECT 'it is a member of ' || g.rolname::text \
      FROM pg_auth_members m JOIN pg_roles g ON g.oid = m.roleid \
     WHERE m.member = $1 AND g.rolname <> 'epigraph_maintenance' \
    ORDER BY 1";

/// Whether `_sqlx_migrations` records `version` as successfully applied.
/// `false` when the table does not exist or this login cannot read it.
async fn migration_recorded(conn: &mut sqlx::PgConnection, version: i64) -> anyhow::Result<bool> {
    let readable: bool = sqlx::query_scalar(
        "SELECT CASE WHEN to_regclass('public._sqlx_migrations') IS NULL THEN false \
                     ELSE has_table_privilege('public._sqlx_migrations', 'SELECT') END",
    )
    .fetch_one(&mut *conn)
    .await?;
    if !readable {
        return Ok(false);
    }
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM public._sqlx_migrations WHERE version = $1 AND success)",
    )
    .bind(version)
    .fetch_one(&mut *conn)
    .await?)
}

/// What a FAIL says about a function that is absent although `_sqlx_migrations`
/// records `version`, the migration that installs it. The check cannot tell the
/// two causes apart, so it names both.
fn absent_although_recorded(version: i64) -> String {
    format!(
        "does not exist, although _sqlx_migrations records migration {version:03}, which \
         installs it. Either it was dropped by mistake: restore the function, its owner and \
         its grants from {version:03}. Or {version:03} was undone and its row kept: there is \
         nothing to restore, and {version:03}'s undo runbook says what to do with the row. \
         Delete the row only if {version:03} is to be applied again, because the next \
         epigraph-migrate then re-applies it. While the row stays, this check fails."
    )
}

/// The role migration 410 moves DELETE on `frames` to, and the definer it
/// owns.
const FRAME_PURGER_ROLE: &str = "epigraph_frame_purger";
const FRAME_PURGER_DEFINER: &str =
    "public.epigraph_custodial_delete_frames(uuid, uuid[], text, jsonb)";

/// Migration 410's control, re-checked against the LIVE catalog (backlog
/// e5afc944): deleting a frame is a custodial act, done only by
/// [`FRAME_PURGER_DEFINER`], which runs as [`FRAME_PURGER_ROLE`]. Each of
/// these silently reopens the bare, unaudited `DELETE FROM frames` on the
/// maintenance DSN that 158 allowed: the definer re-owned away from the role;
/// DELETE on `frames` granted back to `epigraph_maintenance` (158's grant
/// re-run by hand); a non-superuser that can act as the role or grant it to
/// itself ([`RETIRER_ISOLATION_FAULTS_SQL`], the same three arms); the role
/// given LOGIN or another privileged attribute, or a membership other than
/// `epigraph_maintenance` ([`FRAME_PURGER_SELF_FAULTS_SQL`], the checks 410
/// itself makes on an existing role). Returns the number of failing checks.
///
/// Presence is read from the catalog (the definer), as the other gates here
/// do. With no definer, a database whose `_sqlx_migrations` records 410 is a
/// FAILURE (the object is gone, e.g. `docs/runbooks/410-undo.sql` run without
/// deleting the version row, so 158's bare delete is back); any other is
/// NOTEd as UNCHECKED, not passing. The bookkeeping only ever turns a skip
/// into a failure, never the reverse. On a `&mut PgConnection` so a test can
/// stage a grant it never commits.
async fn verify_frame_purger(conn: &mut sqlx::PgConnection) -> anyhow::Result<usize> {
    let owner: Option<String> = sqlx::query_scalar(
        "SELECT pg_get_userbyid(p.proowner)::text FROM pg_proc p \
          WHERE p.oid = to_regprocedure($1)",
    )
    .bind(FRAME_PURGER_DEFINER)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(owner) = owner else {
        if migration_recorded(&mut *conn, 410).await? {
            eprintln!(
                "FAIL: migration 410 is recorded applied, but {FRAME_PURGER_DEFINER} does not \
                 exist, so its custodial frame delete is gone (410-undo run with the version \
                 row kept?). Re-apply 410's sections, or delete its _sqlx_migrations row and \
                 re-run the migrations."
            );
            return Ok(1);
        }
        eprintln!(
            "NOTE: skipping the custodial frame-delete check: migration 410, which installs \
             {FRAME_PURGER_DEFINER}, has not been applied. Until it is, this check is \
             UNCHECKED, not passing (epigraph_maintenance may still hold 158's DELETE on \
             frames)."
        );
        return Ok(0);
    };
    let mut faults: Vec<String> = Vec::new();
    if owner != FRAME_PURGER_ROLE {
        faults.push(format!(
            "{FRAME_PURGER_DEFINER} is owned by '{owner}', not '{FRAME_PURGER_ROLE}'"
        ));
    }
    let maint_deletes: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1) \
            AND has_table_privilege($1, 'public.frames', 'DELETE')",
    )
    .bind(MAINTENANCE_ROLE)
    .fetch_one(&mut *conn)
    .await?;
    if maint_deletes {
        faults.push(format!(
            "'{MAINTENANCE_ROLE}' holds DELETE on public.frames again, so any maintenance \
             login can delete a frame with no custodian and no audit row"
        ));
    }
    let role: Option<sqlx::postgres::types::Oid> =
        sqlx::query_scalar("SELECT oid FROM pg_roles WHERE rolname = $1")
            .bind(FRAME_PURGER_ROLE)
            .fetch_optional(&mut *conn)
            .await?;
    if let Some(role) = role {
        for sql in [RETIRER_ISOLATION_FAULTS_SQL, FRAME_PURGER_SELF_FAULTS_SQL] {
            let isolation: Vec<String> = sqlx::query_scalar(sql)
                .bind(role)
                .fetch_all(&mut *conn)
                .await?;
            faults.extend(
                isolation
                    .into_iter()
                    .map(|f| format!("'{FRAME_PURGER_ROLE}' is not isolated: {f}")),
            );
        }
    } else {
        faults.push(format!("role '{FRAME_PURGER_ROLE}' does not exist"));
    }
    for fault in &faults {
        eprintln!(
            "FAIL: migration 410's custodial frame delete: {fault}. Only \
             epigraph_custodial_delete_frames, for a live role:platform-custodian, may delete a \
             frame on the maintenance DSN. Revoke the grant or the attribute, or re-own the \
             definer (docs/runbooks/410-undo.sql names the statements)."
        );
    }
    Ok(faults.len())
}

/// The role migration 161 gates agent-identity registration on.
const IDENTITY_ATTESTOR_ROLE: &str = "epigraph_identity_attestor";

/// Migrations 161 and 350 (backlog cfaa5065): no role but the host may act as
/// [`IDENTITY_ATTESTOR_ROLE`], which alone may execute
/// `epigraph_register_agent_identity`. Both migrations refuse to apply over an
/// attestor that is not isolated, but a grant made after them (a hand
/// `GRANT ... WITH ADMIN OPTION`, a new CREATEROLE login) silently lets that
/// login register any identity under any parent; this reports it. Every fault
/// `epigraph_identity_attestor_faults()` names is a failure (from 350 on it
/// names ADMIN OPTION holders and non-superuser CREATEROLE roles as well as
/// members). Skipped with a NOTE when the function does not exist (before
/// 161) or the role does not (it is optional: a cluster where 161 could not
/// create it registers no identities). On a `&mut PgConnection` so a test can
/// stage a grant in a transaction it never commits (roles are cluster-wide).
async fn verify_identity_attestor_isolation(
    conn: &mut sqlx::PgConnection,
) -> anyhow::Result<usize> {
    let (function, role): (bool, bool) = sqlx::query_as(
        "SELECT to_regprocedure('public.epigraph_identity_attestor_faults()') IS NOT NULL, \
                EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)",
    )
    .bind(IDENTITY_ATTESTOR_ROLE)
    .fetch_one(&mut *conn)
    .await?;
    if !function {
        eprintln!(
            "NOTE: skipping the attestor isolation check: migration 161 has not been applied, \
             so public.epigraph_identity_attestor_faults() does not exist."
        );
        return Ok(0);
    }
    if !role {
        eprintln!(
            "NOTE: skipping the attestor isolation check: the role \
             '{IDENTITY_ATTESTOR_ROLE}' does not exist, so no host registers agent identities \
             here (docs/deploy.md, migration 161)."
        );
        return Ok(0);
    }
    let faults: Vec<String> =
        sqlx::query_scalar("SELECT unnest(public.epigraph_identity_attestor_faults())")
            .fetch_all(&mut *conn)
            .await?;
    for fault in &faults {
        eprintln!(
            "FAIL: '{IDENTITY_ATTESTOR_ROLE}' (migrations 161, 350) is not isolated: {fault}. \
             Only the host may act as that role, which alone registers agent identities; a \
             non-superuser that can act as it, or grant it to itself, can register any identity \
             under any parent. Revoke the grant or the attribute."
        );
    }
    Ok(faults.len())
}

/// [`DEFINER_FUNCTIONS`] (all installed by 070) plus every
/// [`DEFERRED_DEFINER_FUNCTIONS`] entry that actually EXISTS on this database,
/// each with the migration a FAIL should name.
///
/// Presence is read from `pg_proc`, not from `_sqlx_migrations`: a database can
/// hold the function without the bookkeeping row (a deleted version row after a
/// checksum re-sync, a dump/restore, a baselined database), and on that shape a
/// bookkeeping gate would skip the only catalog check for a silently no-opped
/// `OWNER TO` while still exiting 0.
///
/// A skipped entry is announced on stderr rather than dropped silently: an
/// operator reading a green `verify` must be able to tell "checked and passed"
/// from "not checked yet". When `_sqlx_migrations` records the entry's migration
/// the entry is not skipped but kept, and the caller reports the missing
/// function: the bookkeeping only ever turns a skip into a failure, never a
/// check into a skip.
async fn applicable_definer_functions(pool: &PgPool) -> anyhow::Result<Vec<(&'static str, i64)>> {
    let mut conn = pool.acquire().await?;
    let mut out: Vec<(&'static str, i64)> = DEFINER_FUNCTIONS.iter().map(|f| (*f, 70)).collect();
    for &(name, version) in DEFERRED_DEFINER_FUNCTIONS {
        let present: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_proc p
                              JOIN pg_namespace n ON n.oid = p.pronamespace
                             WHERE n.nspname = 'public' AND p.proname = $1)",
        )
        .bind(name)
        .fetch_one(&mut *conn)
        .await?;
        if present || migration_recorded(&mut conn, version).await? {
            out.push((name, version));
        } else {
            eprintln!(
                "NOTE: skipping the ownership check for public.{name} — the function does not \
                 exist on this database, and no readable _sqlx_migrations row records \
                 migration {version}, which installs it. That is the \
                 EXPECTED state at plan 9.2 step 11c, which runs this pre-flight before the \
                 later migrations. Re-run verify after {version} applies; until then this \
                 definer body is UNCHECKED, not passing."
            );
        }
    }
    Ok(out)
}

/// Assert that the migrations in [`DEFINER_FUNCTIONS`] and
/// [`DEFERRED_DEFINER_FUNCTIONS`] actually re-owned their `SECURITY DEFINER`
/// bodies. Returns the number of failing checks.
///
/// # Why this is a `verify` check and not a migration assertion
///
/// All three migrations wrap their `ALTER FUNCTION … OWNER TO
/// epigraph_maintenance` in
/// `IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance')`
/// and **silently no-op** when the role is absent. That is not hypothetical:
/// migration 060 creates the roles inside a `DO` block that catches
/// `insufficient_privilege` and only `RAISE NOTICE`s, precisely because a
/// managed-PostgreSQL migration role may lack `CREATEROLE`.
///
/// The two failure modes are opposite and both silent at deploy time:
///
/// * **070 — a LEAK.** 070's own comment: *"a filtered read of `claims` returns
///   NOT FOUND, epigraph_node_tenancy then yields its ('public', world)
///   fallback, and a private endpoint would be stamped PUBLIC. That is a LEAK,
///   not an error, so ownership is a security control here and not tidiness."*
///   An app-owned body is RLS-filtered the moment PR-17 arms the predicate.
/// * **071 — an OUTAGE.** `epigraph_definer_bypass()` is
///   `pg_has_role(CURRENT_USER, …)` evaluated as the FUNCTION OWNER, so an
///   app-owned shim returned false and every `ownership` write raised 42501.
///   Historical since PR-22: migration 084 drops both the table and 071's shim,
///   so this arm has no subject left and its entry is gone from
///   [`DEFINER_FUNCTIONS`]. The other three arms are unaffected.
/// * **086 — a DEGRADED READ CONTROL (PR-24).** `epigraph_claim_tenancy_by_ids`
///   reaches `claims` only through `claims_tenancy`'s definer-bypass disjunct.
///   An app-owned body is policy-filtered like any other reader, so it returns
///   FEWER rows with no error, and `ClaimRepository::hidden_claim_ids` — which
///   decides what `GET /api/v1/events` and the webhook fan-out suppress —
///   degrades back toward reporting nothing hidden. Same silent shape as 070's,
///   on a read path. **And the stake is wider than that one function**: as of
///   PR-25 `EventRepository::list` reads both of its arms through the same
///   body, so the degradation also reaches the persisted half of
///   `GET /api/v1/events`, `GET /api/v1/graph/snapshot/:version` and MCP
///   `list_events` — three surfaces with no Rust-side backstop, where this
///   function is the sole filter. Sole filter, not total coverage: the
///   predicate classifies `claims` rows only, and that scope limit is ledgered
///   separately as `F-PR25-event-suppression-is-claims-keyed-only` and
///   documented at `EventRepository::list` itself.
///
/// A hard failure inside the migration is the wrong instrument (a failed
/// migration records no row, so a missing role becomes a permanent restart
/// loop). `verify`'s exit code is the documented week-11c pre-flight, so the
/// check belongs here, where an operator can act on it.
///
/// A missing FUNCTION is reported too, once its migration is recorded: the
/// function may have been dropped or rolled back without its version row.
async fn verify_definer_ownership(pool: &PgPool) -> anyhow::Result<usize> {
    // The role must exist at all. `epigraph_definer_bypass()` is written to
    // return FALSE rather than error when it is missing, so every definer body
    // below is silently downgraded with no other signal.
    let role_exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)")
            .bind(MAINTENANCE_ROLE)
            .fetch_one(pool)
            .await?;
    if !role_exists {
        eprintln!(
            "FAIL: role '{MAINTENANCE_ROLE}' does not exist. Migration 060 only RAISE NOTICEs \
             when the migration role lacks CREATEROLE, and every later migration that re-owns \
             a SECURITY DEFINER function to it then SKIPS its ALTER FUNCTION ... OWNER TO and \
             still reports success. This branch returns BEFORE the per-function checks below, \
             so none of them ran. Provision the role out of band and re-run verify, which \
             then names each function to re-own."
        );
        return Ok(1);
    }

    let mut failures = 0usize;
    for (f, version) in applicable_definer_functions(pool).await? {
        // ==============================================================
        // THE PREDICATE IS `pg_has_role(owner, epigraph_maintenance,
        // MEMBER)`, NOT `rolname = 'epigraph_maintenance'`.
        //
        // That is EXACTLY what `epigraph_definer_bypass()` (migration 067)
        // evaluates -- `pg_has_role(current_user, 'epigraph_maintenance',
        // 'MEMBER')`, with current_user being the FUNCTION OWNER inside a
        // SECURITY DEFINER frame. String equality would be strictly stricter
        // than the control it protects and would fail two VALID deploys:
        // a body owned by a role that is a MEMBER of epigraph_maintenance, and
        // a superuser-owned body (pg_has_role is true of a superuser for every
        // role). A deploy gate that blocks a working configuration, whose only
        // documented remedy is "re-apply 070", would not clear.
        //
        // MEASURED on the throwaway: pg_has_role('epigraph_app', ..) = false,
        // ('epigraph_maintenance', ..) = true, ('epigraph', ..) = true
        // (superuser), ('epigraph_seed', ..) = false. So the app-owned case
        // this exists to catch still fails, which is the point.
        //
        // OVERLOADS (179 added mode-taking overloads of two registered
        // verbs): the register names a function, not a signature, so every
        // overload of the name is checked by reporting the WORST-owned one
        // (`false` sorts first). A bare `LIMIT 1` would check whichever
        // overload the catalog returned first and could pass a misowned one.
        // ==============================================================
        let owner: Option<(String, bool)> = sqlx::query_as(
            "SELECT r.rolname, pg_has_role(r.rolname, $2, 'MEMBER')
               FROM pg_proc p
               JOIN pg_namespace n ON n.oid = p.pronamespace
               JOIN pg_roles r ON r.oid = p.proowner
              WHERE n.nspname = 'public' AND p.proname = $1
              ORDER BY pg_has_role(r.rolname, $2, 'MEMBER') ASC, p.oid
              LIMIT 1",
        )
        .bind(f)
        .bind(MAINTENANCE_ROLE)
        .fetch_optional(pool)
        .await?;

        match owner {
            None => {
                failures += 1;
                let mut conn = pool.acquire().await?;
                let why = if migration_recorded(&mut conn, version).await? {
                    absent_although_recorded(version)
                } else {
                    format!(
                        "does not exist. Apply migration {version:03}, which installs it, \
                         before running this."
                    )
                };
                eprintln!("FAIL: SECURITY DEFINER function public.{f} {why}");
            }
            Some((_, true)) => {}
            // 251: the ledger's helper belongs to the ledger's owner, which no
            // login can act as; `verify_bba_guard_owner` checks it in full.
            Some((rolname, false))
                if rolname == LEDGER_OWNER_ROLE && LEDGER_OWNED_DEFINERS.contains(&f) => {}
            Some((rolname, false)) => {
                failures += 1;
                let stake = match version {
                    70 => {
                        " For 070's bodies that stamps a private endpoint PUBLIC (arm (b) of \
                         the tenancy derivation)."
                    }
                    86 => {
                        " For 086's read helper that degrades the read-side suppression \
                         control it backs."
                    }
                    _ => "",
                };
                eprintln!(
                    "FAIL: public.{f} is owned by '{rolname}', which is not a member of \
                     '{MAINTENANCE_ROLE}'. Migration {version:03} re-owns it only when the role \
                     exists (060 only NOTICEs on insufficient_privilege), so without the role \
                     that is a SILENT no-op. The body then runs with that owner's rights, and \
                     row security can filter what it reads with no error.{stake} Re-apply \
                     {version:03}'s ALTER FUNCTION ... OWNER TO with the role provisioned."
                );
            }
        }
    }
    Ok(failures)
}

/// The EXECUTE register [`verify_operator_function_grants`] checks: `(name,
/// signature, app_must_execute)` per definer whose callers matter. `name`
/// keys the presence check (the act-taking overloads are keyed on
/// `epigraph_consume_admin_act`, see their note); `signature` is what is
/// checked. Module scope so the tests can hold it against
/// [`DEFERRED_DEFINER_FUNCTIONS`] (backlog a2b079a1).
const OPERATOR_FUNCTION_GRANTS: &[(&str, &str, bool)] = &[
    // 077 (re-granted by 092): the group policies call it on the application
    // role's own reads and writes of `group_memberships` and
    // `group_key_epochs`.
    (
        "epigraph_is_group_creator",
        "public.epigraph_is_group_creator(uuid)",
        true,
    ),
    // 077 (re-granted by 105): `AgentRepository::ensure_personal_group`.
    (
        "epigraph_ensure_personal_group",
        "public.epigraph_ensure_personal_group(uuid)",
        true,
    ),
    // 077: the agent upsert at client provisioning, in `AgentRepository`.
    (
        "epigraph_provision_oauth_agent",
        "public.epigraph_provision_oauth_agent(bytea, text, text)",
        true,
    ),
    // 106: the two membership writes of `CommunityRepository`.
    (
        "epigraph_community_add_member",
        "public.epigraph_community_add_member(uuid, uuid, uuid)",
        true,
    ),
    (
        "epigraph_community_remove_member",
        "public.epigraph_community_remove_member(uuid, uuid, uuid)",
        true,
    ),
    // 118: the privileged-session predicate. The application role's own
    // statements call it through SECURITY INVOKER trigger bodies
    // (`match_candidates`, `agents`), so without EXECUTE those writes are 42501.
    (
        "epigraph_lockdown_privileged",
        "public.epigraph_lockdown_privileged()",
        true,
    ),
    // 118: the credential definers. 118 leaves the application role no direct
    // UPDATE or DELETE on the credential tables, so the login, token, session,
    // client-link and agent-key paths call these as the request DSN: without
    // EXECUTE every login and token refresh fails 42501.
    (
        "epigraph_refresh_token_check",
        "public.epigraph_refresh_token_check(bytea)",
        true,
    ),
    (
        "epigraph_refresh_token_rotate",
        "public.epigraph_refresh_token_rotate(bytea, bytea, timestamptz)",
        true,
    ),
    (
        "epigraph_refresh_token_revoke",
        "public.epigraph_refresh_token_revoke(uuid, text)",
        true,
    ),
    (
        "epigraph_refresh_token_revoke_by_hash",
        "public.epigraph_refresh_token_revoke_by_hash(bytea)",
        true,
    ),
    (
        "epigraph_refresh_token_revoke_client",
        "public.epigraph_refresh_token_revoke_client(uuid)",
        true,
    ),
    (
        "epigraph_oauth_code_consume",
        "public.epigraph_oauth_code_consume(bytea)",
        true,
    ),
    (
        "epigraph_oauth_session_to_consent",
        "public.epigraph_oauth_session_to_consent(text, text, uuid, text[])",
        true,
    ),
    (
        "epigraph_oauth_session_take",
        "public.epigraph_oauth_session_take(text)",
        true,
    ),
    (
        "epigraph_oauth_client_lock_for_link",
        "public.epigraph_oauth_client_lock_for_link(uuid)",
        true,
    ),
    (
        "epigraph_oauth_client_link_agent",
        "public.epigraph_oauth_client_link_agent(uuid, uuid)",
        true,
    ),
    (
        "epigraph_agent_key_set_status",
        "public.epigraph_agent_key_set_status(uuid, text, text, uuid)",
        true,
    ),
    // 118: the reuse response, reached only from the check and rotate definers
    // as their owner. 118 grants it to no one.
    (
        "epigraph_refresh_token_on_reuse",
        "public.epigraph_refresh_token_on_reuse(bytea)",
        false,
    ),
    // 118 granted the approval to the application role; 188 revoked it, and
    // 348's owner-naming overload never had it: approving a client is a
    // maintenance act.
    (
        "epigraph_oauth_client_approve",
        "public.epigraph_oauth_client_approve(uuid, text[], uuid)",
        false,
    ),
    (
        "epigraph_oauth_client_approve",
        "public.epigraph_oauth_client_approve(uuid, text[], uuid, uuid)",
        false,
    ),
    // 472: what an analysis's conclusions decide. It answers for any claim id,
    // so only the maintenance-owned definers and the operator tools call it.
    (
        "epigraph_analysis_conclusion_tenancy",
        "public.epigraph_analysis_conclusion_tenancy(uuid[], uuid, uuid)",
        false,
    ),
    // 439: records a `claims:admin` borrow. The MCP server calls it on the
    // borrowed act's own stamped transaction, which the application role runs.
    (
        "epigraph_record_admin_borrow",
        "public.epigraph_record_admin_borrow(uuid, uuid, uuid)",
        true,
    ),
    // 440: the borrow's recorded caller. The SECURITY INVOKER guards on
    // `claims` and `edges` and every retiring statement call it as the
    // application role; without EXECUTE every retirement is refused 42501.
    (
        "epigraph_admin_borrow_caller",
        "public.epigraph_admin_borrow_caller(uuid)",
        true,
    ),
    // 498: called by the request path on the caller's own stamp; it re-checks
    // the grant on the token's client record itself.
    (
        "epigraph_revoke_claim_signature",
        "public.epigraph_revoke_claim_signature(uuid, uuid, uuid, text, uuid, bytea)",
        true,
    ),
    // 413: the source-end ownership predicate. Read by the tenancy trigger and
    // the publicize definer as their (maintenance) owner; the application
    // role never calls it.
    (
        "epigraph_edge_source_owned",
        "public.epigraph_edge_source_owned(text, text)",
        false,
    ),
    // 482: the source claim's owner of a claim-to-claim edge, read as 413's is.
    (
        "epigraph_edge_claim_source_owner",
        "public.epigraph_edge_claim_source_owner(text, text, uuid)",
        false,
    ),
    (
        "epigraph_operator_actor",
        "public.epigraph_operator_actor(uuid)",
        true,
    ),
    (
        "epigraph_operator_of_author",
        "public.epigraph_operator_of_author(uuid)",
        true,
    ),
    (
        "epigraph_operates_agents",
        "public.epigraph_operates_agents(uuid)",
        true,
    ),
    (
        "epigraph_link_operator",
        "public.epigraph_link_operator(uuid, uuid)",
        false,
    ),
    (
        "epigraph_link_retired_agent",
        "public.epigraph_link_retired_agent(uuid, uuid)",
        false,
    ),
    // 116 (batch HTTP-id): the attested retire of a former shared signer
    // is a link function too, so the request DSN must not call it.
    (
        "epigraph_link_retired_shared_signer",
        "public.epigraph_link_retired_shared_signer(uuid, uuid, uuid[])",
        false,
    ),
    // 122 (operator binding). `default_decl_for_author` calls the check on
    // the request path, so a missing grant is 42501 on every default-decl
    // claim write once armed; the three reads it and the trigger use are
    // app-callable for the same reason. Arming is a maintenance act.
    (
        "epigraph_require_bound_author",
        "public.epigraph_require_bound_author(uuid)",
        true,
    ),
    (
        "epigraph_author_binding",
        "public.epigraph_author_binding(uuid)",
        true,
    ),
    (
        "epigraph_is_human_operator",
        "public.epigraph_is_human_operator(uuid)",
        true,
    ),
    (
        "epigraph_operator_binding_enforced",
        "public.epigraph_operator_binding_enforced()",
        true,
    ),
    (
        "epigraph_arm_operator_binding",
        "public.epigraph_arm_operator_binding()",
        false,
    ),
    (
        "epigraph_operator_writes_group",
        "public.epigraph_operator_writes_group(uuid, uuid)",
        true,
    ),
    (
        "epigraph_require_operator_scope",
        "public.epigraph_require_operator_scope(uuid, uuid)",
        true,
    ),
    // Registering a human is a maintenance act; the request DSN must not.
    (
        "epigraph_register_human_operator",
        "public.epigraph_register_human_operator(uuid, text, uuid)",
        false,
    ),
    // The writer binding the claims trigger applies (review SEC-1/2/4):
    // the request path's workflow-ingest caller check calls the first two,
    // and every read is app-callable for the trigger's own reason.
    (
        "epigraph_require_bound_writer",
        "public.epigraph_require_bound_writer(uuid)",
        true,
    ),
    (
        "epigraph_require_writer_scope",
        "public.epigraph_require_writer_scope(uuid, uuid)",
        true,
    ),
    (
        "epigraph_require_attributable",
        "public.epigraph_require_attributable(uuid, uuid, boolean)",
        true,
    ),
    (
        "epigraph_human_of",
        "public.epigraph_human_of(uuid, boolean)",
        true,
    ),
    (
        "epigraph_operator_binding_armed",
        "public.epigraph_operator_binding_armed()",
        true,
    ),
    (
        "epigraph_revoke_human_operator",
        "public.epigraph_revoke_human_operator(uuid, text)",
        false,
    ),
    // Registering a system agent (migration 148) is a maintenance act.
    (
        "epigraph_register_system_agent",
        "public.epigraph_register_system_agent(text, uuid, text)",
        false,
    ),
    // 149 (the author-binding allowlist): allowing and revoking a client
    // are maintenance acts, and the read helper is reached only through
    // the two re-bodied binding reads above.
    (
        "epigraph_allow_author_binding_client",
        "public.epigraph_allow_author_binding_client(uuid, uuid, text)",
        false,
    ),
    (
        "epigraph_revoke_author_binding_client",
        "public.epigraph_revoke_author_binding_client(uuid, text)",
        false,
    ),
    (
        "epigraph_allowlisted_operator",
        "public.epigraph_allowlisted_operator(uuid)",
        false,
    ),
    // A link function: the request DSN must never record links.
    (
        "epigraph_link_legacy_authors",
        "public.epigraph_link_legacy_authors(uuid, uuid[], timestamp with time zone)",
        false,
    ),
    // 123 (the custodian role): the request path reads its OWN role
    // (subject-bound readers) and the audit trail; granting, ending,
    // recording a custodial act and the unbound roster read are
    // maintenance acts the request DSN must never call.
    (
        "epigraph_live_role_assignment",
        "public.epigraph_live_role_assignment(uuid, text, timestamp with time zone)",
        false,
    ),
    (
        "epigraph_role_assignment_for",
        "public.epigraph_role_assignment_for(uuid, text, timestamp with time zone)",
        true,
    ),
    (
        "epigraph_holds_role",
        "public.epigraph_holds_role(uuid, text, timestamp with time zone)",
        true,
    ),
    (
        "epigraph_grant_role",
        "public.epigraph_grant_role(text, uuid, timestamp with time zone, timestamp with time zone, uuid, text)",
        false,
    ),
    (
        "epigraph_end_role_assignment",
        "public.epigraph_end_role_assignment(uuid, text)",
        false,
    ),
    (
        "epigraph_record_custodial_act",
        "public.epigraph_record_custodial_act(uuid, uuid, text, text, uuid, jsonb)",
        false,
    ),
    (
        "epigraph_platform_audit",
        "public.epigraph_platform_audit(timestamp with time zone, integer)",
        true,
    ),
    // 124 (passkeys): the unauthenticated enrollment ceremony runs on the
    // request DSN, so its three definers (the reader, the challenge store,
    // the completion) are app-callable; opening a ticket and revoking a
    // passkey are maintenance acts the request DSN must never call.
    (
        "epigraph_create_passkey_enrollment",
        "public.epigraph_create_passkey_enrollment(uuid, text, text)",
        false,
    ),
    (
        "epigraph_enrollment_for_ceremony",
        "public.epigraph_enrollment_for_ceremony(uuid)",
        true,
    ),
    (
        "epigraph_set_passkey_enrollment_challenge",
        "public.epigraph_set_passkey_enrollment_challenge(uuid, jsonb)",
        true,
    ),
    (
        "epigraph_complete_passkey_enrollment",
        "public.epigraph_complete_passkey_enrollment(uuid, bytea, jsonb, uuid, text, boolean, boolean)",
        true,
    ),
    (
        "epigraph_revoke_passkey",
        "public.epigraph_revoke_passkey(uuid, text)",
        false,
    ),
    // 125 (elevation): the ticket API, the unauthenticated ceremony, the
    // elevate grant and the viewer's liveness check all run on the request
    // DSN, so the nine principal-bound or ticket-keyed definers are
    // app-callable. The three unbound helpers are NOT: "who may elevate",
    // "whose family is this" for any person would be a roster oracle, and
    // ending another person's expired sessions is not the request DSN's.
    (
        "epigraph_create_elevation_ticket",
        "public.epigraph_create_elevation_ticket(uuid, uuid, text, text, bytea)",
        true,
    ),
    (
        "epigraph_ticket_for_ceremony",
        "public.epigraph_ticket_for_ceremony(uuid)",
        true,
    ),
    (
        "epigraph_set_elevation_ticket_challenge",
        "public.epigraph_set_elevation_ticket_challenge(uuid, jsonb)",
        true,
    ),
    (
        "epigraph_passkeys_for_ticket",
        "public.epigraph_passkeys_for_ticket(uuid)",
        true,
    ),
    (
        "epigraph_confirm_elevation",
        "public.epigraph_confirm_elevation(uuid, bytea, bigint, boolean, jsonb)",
        true,
    ),
    (
        "epigraph_redeem_elevation_ticket",
        "public.epigraph_redeem_elevation_ticket(uuid, bytea, uuid)",
        true,
    ),
    (
        "epigraph_elevation_live",
        "public.epigraph_elevation_live(uuid, uuid)",
        true,
    ),
    (
        "epigraph_end_elevation",
        "public.epigraph_end_elevation(uuid, text)",
        true,
    ),
    (
        "epigraph_is_elevated",
        "public.epigraph_is_elevated()",
        true,
    ),
    (
        "epigraph_live_elevating_assignment",
        "public.epigraph_live_elevating_assignment(uuid, timestamp with time zone)",
        false,
    ),
    (
        "epigraph_family_of_person_is_live",
        "public.epigraph_family_of_person_is_live(uuid, uuid, uuid)",
        false,
    ),
    (
        "epigraph_elevated_access_ready",
        "public.epigraph_elevated_access_ready()",
        false,
    ),
    (
        "epigraph_elevation_session_is_live",
        "public.epigraph_elevation_session_is_live(uuid)",
        false,
    ),
    (
        "epigraph_end_expired_elevations",
        "public.epigraph_end_expired_elevations(uuid, uuid)",
        false,
    ),
    // 127 (the elevated-access log): the API's response layer and the MCP
    // tool-call wrapper record on the request DSN, and the subject's read
    // policy calls the admin-group helper as the application role, so all
    // three are app-callable: the recorder refuses an unelevated
    // connection (ELV07), the helper answers only for the caller, and the
    // audit reader returns nothing to an unentitled caller.
    (
        "epigraph_record_elevated_access",
        "public.epigraph_record_elevated_access(text, jsonb, integer, uuid[])",
        true,
    ),
    (
        "epigraph_admin_group_ids",
        "public.epigraph_admin_group_ids()",
        true,
    ),
    (
        "epigraph_elevated_access_audit",
        "public.epigraph_elevated_access_audit(timestamp with time zone, integer)",
        true,
    ),
    // 128 (the admin-scope arming switch): the token endpoint reads the
    // switch and records the would-strip measurement on the request DSN,
    // so both are app-callable; arming and disarming are maintenance acts.
    (
        "epigraph_admin_scopes_armed",
        "public.epigraph_admin_scopes_armed()",
        true,
    ),
    (
        "epigraph_record_admin_scope_would_strip",
        "public.epigraph_record_admin_scope_would_strip(uuid, text, text[])",
        true,
    ),
    (
        "epigraph_set_admin_scope_enforcement",
        "public.epigraph_set_admin_scope_enforcement(boolean, text)",
        false,
    ),
    // 130 (pending admin acts): proposing (elevation-gated) and the
    // act-keyed confirmation ceremony run on the request DSN, so they are
    // app-callable; consuming an act, the passkey oracle and the
    // act-taking forms of the maintenance verbs are maintenance acts.
    (
        "epigraph_propose_admin_act",
        "public.epigraph_propose_admin_act(text, jsonb, text, text)",
        true,
    ),
    (
        "epigraph_act_for_ceremony",
        "public.epigraph_act_for_ceremony(uuid)",
        true,
    ),
    (
        "epigraph_set_admin_act_challenge",
        "public.epigraph_set_admin_act_challenge(uuid, jsonb)",
        true,
    ),
    (
        "epigraph_passkeys_for_act",
        "public.epigraph_passkeys_for_act(uuid)",
        true,
    ),
    // 200: the anchored enrollment page's reader, app-callable like 124's
    // ceremony reader; the compromised revoke is a maintenance act like
    // 124's revoke, which the request DSN must never call.
    (
        "epigraph_enrollment_anchor",
        "public.epigraph_enrollment_anchor(uuid)",
        true,
    ),
    (
        "epigraph_revoke_passkey_compromised",
        "public.epigraph_revoke_passkey_compromised(uuid, text)",
        false,
    ),
    // 206: claim visibility controls, all five app-callable. The two
    // reads run on every claim write that names no visibility
    // (`ClaimRepository::resolve_visibility_choice`), so a
    // missing grant there is 42501 on every default write, an outage like
    // 107's actor read; the three writes are the publicize, share and
    // default-team surfaces, which would be refused outright.
    (
        "epigraph_writable_teams",
        "public.epigraph_writable_teams(uuid)",
        true,
    ),
    // 234: `Viewer::resolve` asks it on EVERY viewer resolution, so a
    // missing grant would be 42501 on every request (an outage), not a
    // feature quietly off. The repo maps only 42883 (no such function,
    // migration not yet applied) to "no team".
    (
        "epigraph_readable_teams",
        "public.epigraph_readable_teams(uuid)",
        true,
    ),
    (
        "epigraph_default_group",
        "public.epigraph_default_group(uuid)",
        true,
    ),
    (
        "epigraph_set_default_group",
        "public.epigraph_set_default_group(uuid)",
        true,
    ),
    (
        "epigraph_publicize_claims",
        "public.epigraph_publicize_claims(uuid[], text)",
        true,
    ),
    (
        "epigraph_share_claims_with_team",
        "public.epigraph_share_claims_with_team(uuid[], uuid, text)",
        true,
    ),
    // 456: the act itself; the three-argument form above is its wrapper for
    // an older binary.
    (
        "epigraph_share_claims_with_team",
        "public.epigraph_share_claims_with_team(uuid[], uuid, text, boolean)",
        true,
    ),
    // 479: the attach trigger runs as the writing session, so without the grant
    // every attach a member makes is 42501. The share's lock set names claims
    // of any group, so only 479's own lock calls it; the binary calls that lock
    // before a share, so without the grant every share is 42501.
    (
        "epigraph_lock_writable_claim_for_attach",
        "public.epigraph_lock_writable_claim_for_attach(uuid)",
        true,
    ),
    // 484: called by the same triggers, so the same grant.
    (
        "epigraph_lock_operator_claim_for_attach",
        "public.epigraph_lock_operator_claim_for_attach(uuid)",
        true,
    ),
    (
        "epigraph_share_lock_set",
        "public.epigraph_share_lock_set(uuid[], uuid, boolean)",
        false,
    ),
    (
        "epigraph_lock_claims_for_share",
        "public.epigraph_lock_claims_for_share(uuid[], uuid, boolean, uuid[])",
        true,
    ),
    // 209: the private-default read runs on every claim write that names
    // no visibility (a missing grant is 42501 on every default write); the
    // setter is the API, MCP and operator-CLI default surface.
    (
        "epigraph_default_private",
        "public.epigraph_default_private(uuid)",
        true,
    ),
    (
        "epigraph_set_agent_default_group",
        "public.epigraph_set_agent_default_group(uuid, uuid, boolean)",
        true,
    ),
    // 207: the bug-report intake's two definers run on the request DSN
    // (MCP submit_bug_report / list_my_bug_reports), so both are
    // app-callable; a missing grant refuses every report (42501).
    (
        "epigraph_submit_bug_report",
        "public.epigraph_submit_bug_report(text, text, text, text, text, text, text, bytea, bytea, text)",
        true,
    ),
    (
        "epigraph_my_bug_reports",
        "public.epigraph_my_bug_reports(integer)",
        true,
    ),
    // 207: the preflight runs on the request DSN before the embedding
    // call; the caller gate takes a principal as an argument, so the
    // request DSN must never call it (an oracle for any agent).
    (
        "epigraph_bug_report_preflight",
        "public.epigraph_bug_report_preflight()",
        true,
    ),
    (
        "epigraph_bug_report_gate",
        "public.epigraph_bug_report_gate(uuid, integer, integer, boolean)",
        false,
    ),
    // 213: every agent client_credentials and refresh grant records its
    // assertion nonce on the request DSN; a missing grant refuses every
    // agent mint (500).
    (
        "epigraph_oauth_assertion_nonce_consume",
        "public.epigraph_oauth_assertion_nonce_consume(bytea, bytea, timestamptz)",
        true,
    ),
    (
        "epigraph_confirm_admin_act",
        "public.epigraph_confirm_admin_act(uuid, bytea, bigint, boolean, jsonb)",
        true,
    ),
    (
        "epigraph_consume_admin_act",
        "public.epigraph_consume_admin_act(uuid, text, bytea, uuid, jsonb)",
        false,
    ),
    (
        "epigraph_has_live_passkey",
        "public.epigraph_has_live_passkey(uuid)",
        false,
    ),
    // The act-taking OVERLOADS share their names with the 123 / 124
    // forms, and the presence check below reads the name; each is
    // therefore keyed on `epigraph_consume_admin_act`, which exists
    // exactly when 130 (and so the overload) does.
    (
        "epigraph_consume_admin_act",
        "public.epigraph_grant_role(text, uuid, timestamp with time zone, timestamp with time zone, uuid, text, uuid)",
        false,
    ),
    (
        "epigraph_consume_admin_act",
        "public.epigraph_end_role_assignment(uuid, text, uuid)",
        false,
    ),
    (
        "epigraph_consume_admin_act",
        "public.epigraph_record_custodial_act(uuid, uuid, text, text, uuid, jsonb, uuid)",
        false,
    ),
    (
        "epigraph_consume_admin_act",
        "public.epigraph_create_passkey_enrollment(uuid, text, text, uuid)",
        false,
    ),
    // 131: the proposer's own acts, principal-bound, on the request DSN.
    (
        "epigraph_admin_acts_of_principal",
        "public.epigraph_admin_acts_of_principal(integer)",
        true,
    ),
    // 161: the shared link body is a link function (maintenance only);
    // the identity registration belongs to the attestor role alone; the
    // prompt-history read is principal-gated and called on the request DSN.
    (
        "epigraph_link_operator_body",
        "public.epigraph_link_operator_body(uuid, uuid, jsonb)",
        false,
    ),
    (
        "epigraph_register_agent_identity",
        "public.epigraph_register_agent_identity(bytea, uuid, text, text, text, bytea, jsonb)",
        false,
    ),
    (
        "epigraph_agent_prompt_history",
        "public.epigraph_agent_prompt_history(uuid)",
        true,
    ),
    // 161 (review CR6): the cut-over's legacy-key backfill is a
    // maintenance act; the request DSN never runs it.
    (
        "epigraph_backfill_legacy_agent_keys",
        "public.epigraph_backfill_legacy_agent_keys()",
        false,
    ),
    // 164 re-states 077's viewer group-set read; `Viewer::resolve` calls
    // it on the request DSN.
    (
        "epigraph_live_memberships",
        "public.epigraph_live_memberships(uuid)",
        true,
    ),
    // 164: creating a team group and changing its roster are maintenance
    // acts; the request DSN must never call them.
    (
        "epigraph_create_team_group",
        "public.epigraph_create_team_group(text, uuid, text)",
        false,
    ),
    (
        "epigraph_team_group_add_member",
        "public.epigraph_team_group_add_member(uuid, uuid, text, text)",
        false,
    ),
    (
        "epigraph_team_group_remove_member",
        "public.epigraph_team_group_remove_member(uuid, uuid, text)",
        false,
    ),
    (
        "epigraph_team_group_set_member_role",
        "public.epigraph_team_group_set_member_role(uuid, uuid, text, text)",
        false,
    ),
    // 165: binding a role to a group is a maintenance act, and the
    // derivation and the roster answer for any principal (a roster
    // oracle); the request DSN calls none of them. It reaches the
    // derivation only through `epigraph_live_memberships` and the claims
    // trigger's writer scope, both maintenance-owned.
    (
        "epigraph_define_group_role",
        "public.epigraph_define_group_role(text, text, uuid, text, boolean, text)",
        false,
    ),
    (
        "epigraph_bind_group_role",
        "public.epigraph_bind_group_role(text, uuid, text, boolean, text)",
        false,
    ),
    // 179: the mode-taking overloads of the same two verbs (a binding
    // that admits the holder and the role's attached agents only).
    (
        "epigraph_bind_group_role",
        "public.epigraph_bind_group_role(text, uuid, text, text, text)",
        false,
    ),
    (
        "epigraph_define_group_role",
        "public.epigraph_define_group_role(text, text, uuid, text, text, text)",
        false,
    ),
    (
        "epigraph_end_group_role_binding",
        "public.epigraph_end_group_role_binding(uuid, text)",
        false,
    ),
    (
        "epigraph_role_derived_memberships",
        "public.epigraph_role_derived_memberships(uuid, timestamp with time zone)",
        false,
    ),
    (
        "epigraph_group_role_roster",
        "public.epigraph_group_role_roster(uuid, timestamp with time zone)",
        false,
    ),
    // 166: attaching and detaching a role's agents is a maintenance act;
    // the request DSN asks whether an agent may run, and reaches the write
    // check only through the maintenance-owned writer checks; never the
    // gate's any-time form.
    (
        "epigraph_attach_agent_to_role",
        "public.epigraph_attach_agent_to_role(text, uuid, timestamp with time zone, \
         timestamp with time zone, text)",
        false,
    ),
    (
        "epigraph_detach_agent_from_role",
        "public.epigraph_detach_agent_from_role(text, uuid, text)",
        false,
    ),
    (
        "epigraph_role_agent_gate",
        "public.epigraph_role_agent_gate(uuid, timestamp with time zone)",
        false,
    ),
    (
        "epigraph_role_agent_may_run",
        "public.epigraph_role_agent_may_run(uuid)",
        true,
    ),
    (
        "epigraph_require_role_holder",
        "public.epigraph_require_role_holder(uuid)",
        false,
    ),
    // The author relief and the write trigger are reached only from
    // maintenance-owned definers and triggers; the application role
    // EXECUTEs neither.
    (
        "epigraph_agent_is_retired",
        "public.epigraph_agent_is_retired(uuid)",
        false,
    ),
    (
        "epigraph_role_agent_write_check",
        "public.epigraph_role_agent_write_check()",
        false,
    ),
    // 180: the legacy-parent rule reads the FORCEd `operator_links` in its
    // own maintenance-owned frame, so an app grant would be an existence
    // oracle over links the application role cannot read; recording a
    // succession after the fact is a maintenance act.
    (
        "epigraph_is_legacy_fleet_parent",
        "public.epigraph_is_legacy_fleet_parent(uuid)",
        false,
    ),
    (
        "epigraph_record_legacy_succession",
        "public.epigraph_record_legacy_succession(uuid, uuid, text, text)",
        false,
    ),
    // 181: the member-removal route marks the re-key obligation through
    // it on the request DSN; without the grant every removal is 42501.
    (
        "epigraph_mark_group_reseal_required",
        "public.epigraph_mark_group_reseal_required(uuid)",
        true,
    ),
    // 191: retiring a live link is a maintenance act; an app grant would
    // let the request DSN end an agent's authority (and revoke its
    // membership) for any agent.
    (
        "epigraph_retire_operator_link",
        "public.epigraph_retire_operator_link(uuid, text, boolean)",
        false,
    ),
    // 198: the request path builds the agent-lookup card through it;
    // without the grant find_agent / get_agent fail 42501.
    (
        "epigraph_disclosed_role_assignments",
        "public.epigraph_disclosed_role_assignments(uuid[])",
        true,
    ),
    // 199: every claim read (REST GET /api/v1/claims/:id, MCP get_claim)
    // calls it on the request DSN for `authored_by.prompt_snapshot`;
    // without the grant every claim read is 42501.
    (
        "epigraph_agent_prompt_snapshot_at",
        "public.epigraph_agent_prompt_snapshot_at(uuid, timestamptz, boolean)",
        true,
    ),
    // 199: every claim read calls it on the request DSN for
    // `authored_by.human` (the filer's and each ingester's human);
    // without the grant every claim read is 42501.
    (
        "epigraph_operator_bound_at",
        "public.epigraph_operator_bound_at(uuid, timestamptz)",
        true,
    ),
    // 366: every document ingest records its entry through it on the
    // request DSN, inside the walk; without the grant every ingest is 42501.
    (
        "epigraph_record_paper_ingest",
        "public.epigraph_record_paper_ingest(uuid, uuid, uuid, text)",
        true,
    ),
    // 366: GET /api/v1/papers reads each listed ingest's record through it
    // on the request DSN; without the grant every paper listing with an
    // ingest is 42501.
    (
        "epigraph_paper_ingest_records",
        "public.epigraph_paper_ingest_records(uuid, uuid[], boolean)",
        true,
    ),
    // 208: MCP `countersign_authorship` calls it on the request DSN as
    // the caller; without the grant every countersign is 42501.
    (
        "epigraph_countersign_authorship",
        "public.epigraph_countersign_authorship(uuid, uuid, text, uuid)",
        true,
    ),
    // 219: the `evolve_step` gate calls it on the request DSN (REST and
    // MCP); without the grant every evolve of an executed step is 42501.
    (
        "epigraph_step_lineage_executors",
        "public.epigraph_step_lineage_executors(uuid)",
        true,
    ),
    // The deferred definers from 161 on that the register missed until its
    // completeness ratchet (backlog a2b079a1); each expectation is the grant
    // its migration makes. 168: MCP `resolve_challenge` resolves through it
    // on the request DSN.
    (
        "epigraph_resolve_challenge",
        "public.epigraph_resolve_challenge(uuid, text, jsonb)",
        true,
    ),
    // 471: resolving calls `_begin` and `_record`, a withdrawal calls
    // `_lock_challenge`, and every reader of a resolution calls `_statuses`, on
    // the request DSN; the rest run only inside them or a trigger.
    ("epigraph_resolution_home", "public.epigraph_resolution_home(uuid[], uuid)", false),
    ("epigraph_resolution_readable", "public.epigraph_resolution_readable(uuid)", false),
    ("epigraph_resolution_subject", "public.epigraph_resolution_subject(text)", false),
    ("epigraph_resolution_answer", "public.epigraph_resolution_answer(uuid)", false),
    ("epigraph_resolution_statuses", "public.epigraph_resolution_statuses(uuid[])", true),
    ("epigraph_resolution_lineage", "public.epigraph_resolution_lineage(uuid[])", false),
    ("epigraph_resolution_lock", "public.epigraph_resolution_lock(uuid[])", false),
    ("epigraph_resolution_lock_challenge", "public.epigraph_resolution_lock_challenge(uuid)", true),
    ("epigraph_resolution_begin", "public.epigraph_resolution_begin(uuid, uuid, uuid, uuid, text)", true),
    ("epigraph_resolution_project", "public.epigraph_resolution_project(text[])", false),
    ("epigraph_resolution_record", "public.epigraph_resolution_record(uuid, uuid, uuid, uuid, uuid, text, uuid[], jsonb)", true),
    ("epigraph_resolution_challenge_withdrawn", "public.epigraph_resolution_challenge_withdrawn()", false),
    ("epigraph_resolution_tenancy", "public.epigraph_resolution_tenancy(uuid)", false),
    ("epigraph_claim_resolutions_follow", "public.epigraph_claim_resolutions_follow()", false),
    ("epigraph_claim_resolution_width_guard", "public.epigraph_claim_resolution_width_guard()", false),
    ("epigraph_claim_resolution_not_retired", "public.epigraph_claim_resolution_not_retired()", false),
    ("epigraph_resolution_scrub", "public.epigraph_resolution_scrub()", false),
    // 184: `retract_bba` / `unretract_bba` call them on the request DSN; each
    // decides the caller's own authority over the BBA.
    (
        "epigraph_retract_mass_function",
        "public.epigraph_retract_mass_function(uuid, text, uuid, uuid)",
        true,
    ),
    (
        "epigraph_unretract_mass_function",
        "public.epigraph_unretract_mass_function(uuid, text, uuid, uuid)",
        true,
    ),
    // 193: the claim-role read (`claim_role`) calls it on the request DSN;
    // 193 grants it to the application role.
    (
        "epigraph_claim_is_compound",
        "public.epigraph_claim_is_compound(uuid)",
        true,
    ),
    // 194: the retracted-row delete guard asks the grant helper as the
    // deleting session (the application role included); the purge itself is
    // a maintenance act the request DSN must never call.
    (
        "epigraph_mf_purge_granted",
        "public.epigraph_mf_purge_granted(uuid)",
        true,
    ),
    (
        "epigraph_purge_mass_functions",
        "public.epigraph_purge_mass_functions(uuid[], text)",
        false,
    ),
    // 202: `WorkflowRepository` calls it on the request DSN; 202 grants it
    // to the application role.
    (
        "epigraph_workflow_name_has_hidden_rows",
        "public.epigraph_workflow_name_has_hidden_rows(text)",
        true,
    ),
    // 236: the unbound live-membership read answers for ANY agent, so the
    // request DSN must never execute it (that is the whole of 236); only
    // maintenance-owned definers and the maintenance DSN call it.
    (
        "epigraph_live_memberships_unbound",
        "public.epigraph_live_memberships_unbound(uuid)",
        false,
    ),
    // 237: every hierarchical outcome report (REST and MCP) calls both on
    // the request DSN, and every `add_step` the lock; without the grants
    // each of those is 42501.
    (
        "epigraph_workflow_lock_readable",
        "public.epigraph_workflow_lock_readable(uuid)",
        true,
    ),
    (
        "epigraph_workflow_record_outcome",
        "public.epigraph_workflow_record_outcome(uuid, boolean, double precision)",
        true,
    ),
    // 237: no request path calls it since ruling 99bf36ee took the admin arm
    // from workflow retirements; the grant stays listed while the definer
    // exists.
    (
        "epigraph_admin_deprecate_workflow_row",
        "public.epigraph_admin_deprecate_workflow_row(uuid, uuid, uuid, jsonb)",
        true,
    ),
    // 364: MCP and REST `delete_step` call it on the request DSN; without the
    // grant every step deletion is 42501.
    (
        "epigraph_retire_plan_members",
        "public.epigraph_retire_plan_members(uuid, uuid[])",
        true,
    ),
    // 414: MCP and REST `add_step`, and the workflow ingest's refill of an
    // existing public row, call it on the request DSN for a public plan in a
    // group the caller does not write; without the grant every such write
    // (the submitter's operator, a delegate, the admin arm) is 42501.
    (
        "epigraph_add_plan_member",
        "public.epigraph_add_plan_member(uuid, uuid[], jsonb[], uuid[], \
         timestamp with time zone[], bytea[], bytea[], uuid, uuid, uuid, boolean)",
        true,
    ),
    // 482: the same callers, for a link out of a plan claim they do not write
    // for; without the grant every such workflow edit is 42501.
    (
        "epigraph_add_plan_claim_link",
        "public.epigraph_add_plan_claim_link(uuid, uuid, uuid, text, jsonb, uuid, \
         timestamp with time zone, bytea, bytea, uuid, uuid, uuid, boolean)",
        true,
    ),
    // 482: and for the link such an edit takes out.
    (
        "epigraph_remove_plan_step_link",
        "public.epigraph_remove_plan_step_link(uuid, uuid, uuid, uuid, uuid)",
        true,
    ),
    // 255: setting a paper's licence is a maintenance act; an app grant
    // would let the request DSN mark any source open-licensed, and so make
    // ingest retain its publisher text.
    (
        "epigraph_set_paper_licence",
        "public.epigraph_set_paper_licence(uuid, text, text)",
        false,
    ),
    // 259: every outcome report that names a step calls it on the request
    // DSN (MCP and REST); without the grant those reports are 42501.
    (
        "epigraph_plan_step_skeleton",
        "public.epigraph_plan_step_skeleton(uuid, uuid[])",
        true,
    ),
    // 263: the person-facing team-group surface (REST and MCP) calls the
    // six on the request DSN as the caller; without a grant each answers
    // 42501. The roster grant check is called by 164's INVOKER group-row
    // guard on every application INSERT into `groups` that it selects;
    // without the grant those inserts fail 42501 instead of GRM06.
    (
        "epigraph_person_create_team_group",
        "public.epigraph_person_create_team_group(text, text)",
        true,
    ),
    (
        "epigraph_invite_to_team_group",
        "public.epigraph_invite_to_team_group(uuid, uuid, text, text)",
        true,
    ),
    (
        "epigraph_accept_group_invitation",
        "public.epigraph_accept_group_invitation(uuid)",
        true,
    ),
    (
        "epigraph_decline_group_invitation",
        "public.epigraph_decline_group_invitation(uuid)",
        true,
    ),
    (
        "epigraph_my_groups",
        "public.epigraph_my_groups()",
        true,
    ),
    (
        "epigraph_my_group_invitations",
        "public.epigraph_my_group_invitations()",
        true,
    ),
    (
        "epigraph_team_group_roster_granted",
        "public.epigraph_team_group_roster_granted(uuid, uuid)",
        true,
    ),
    // 264: restoring a role's successor attaches identities by name, a
    // maintenance act like 166's attach; the request DSN never calls it.
    (
        "epigraph_restore_role_successor",
        "public.epigraph_restore_role_successor(text, uuid, uuid, timestamp with time zone, \
         text)",
        false,
    ),
    // 239: the key rotation definer. No EXECUTE for the application role
    // (239 section 1c: it would re-open the INSERT 239 revokes from it).
    (
        "epigraph_agent_key_rotate",
        "public.epigraph_agent_key_rotate(uuid, bytea)",
        false,
    ),
    // 254: the hierarchical cycle walk, called by the application's edge
    // writers.
    (
        "epigraph_edges_reach",
        "public.epigraph_edges_reach(uuid, uuid, text[])",
        true,
    ),
    // 269: the agent-lookup card's reverse binding read (find_agent /
    // get_agent, on the request DSN); without the grant every card is
    // 42501.
    (
        "epigraph_agents_linked_to_operator",
        "public.epigraph_agents_linked_to_operator(uuid)",
        true,
    ),
    // 269: the agent-lookup card's role attachments, same path.
    (
        "epigraph_disclosed_role_attachments",
        "public.epigraph_disclosed_role_attachments(uuid[])",
        true,
    ),
    // 285: the ceremony pages' assertion handlers call it on the request DSN
    // (unstamped, keyed by the ticket or act id) for every standing refusal;
    // without the grant every such refusal answers 500 instead of its 403 /
    // 503, still refused.
    (
        "epigraph_record_passkey_standing_refusal",
        "public.epigraph_record_passkey_standing_refusal(text, uuid, uuid, text, text)",
        true,
    ),
    // 273: group info calls it on the request DSN; without the grant it is
    // 42501. (The agent routes and `find_agent` / `get_agent` decide profile
    // details through 309's disclosure instead, whose 343 body applies the
    // same live-row rule.)
    (
        "epigraph_group_live_roster",
        "public.epigraph_group_live_roster(uuid)",
        true,
    ),
    // 309: the human-identity disclosure session wrappers, called on the
    // request DSN by every surface that names an agent; without the grant
    // every such read is 42501. The core and the evidence helper are
    // maintenance-only: an application-callable explicit audience would be a
    // membership oracle.
    (
        "epigraph_agent_disclosure",
        "public.epigraph_agent_disclosure(uuid)",
        true,
    ),
    (
        "epigraph_human_named_to_viewer",
        "public.epigraph_human_named_to_viewer(uuid)",
        true,
    ),
    (
        "epigraph_agent_disclosure_for",
        "public.epigraph_agent_disclosure_for(uuid, uuid, uuid[], boolean)",
        false,
    ),
    (
        "epigraph_is_human_principal",
        "public.epigraph_is_human_principal(uuid)",
        false,
    ),
    // 310: the MCP tool set_profile_visibility and PUT /api/v1/agents/:id call
    // it on the request DSN; without the grant every opt-in is 42501.
    (
        "epigraph_set_profile_visibility",
        "public.epigraph_set_profile_visibility(text)",
        true,
    ),
    // 315: the role projection's owner rule is called only by the two
    // maintenance-owned triggers; an application-callable one would answer
    // "which group is role X bound to" (a binding oracle).
    (
        "epigraph_role_edge_owner",
        "public.epigraph_role_edge_owner(text, uuid)",
        false,
    ),
    // 318: the genuine-projection re-own is called only by the binding
    // trigger; an application-callable one would let any session drive
    // personal-group mints and re-own every role's projections.
    (
        "epigraph_reown_role_projection_edges",
        "public.epigraph_reown_role_projection_edges(text)",
        false,
    ),
    // 346: 077's RLS policies on `group_memberships` and the privatization
    // plans call it on the request DSN (policy expressions run with the
    // invoker's privileges); without the grant every roster write is 42501.
    (
        "epigraph_is_group_admin",
        "public.epigraph_is_group_admin(uuid)",
        true,
    ),
    // 268: the prompt-history listing calls it on the request DSN; without
    // the grant every listing is 42501.
    (
        "epigraph_agent_prompt_history_meta",
        "public.epigraph_agent_prompt_history_meta(uuid, integer, uuid, timestamptz, uuid, integer)",
        true,
    ),
    // 276: the prompt-history file read calls it on the request DSN; without
    // the grant every file read is 42501.
    (
        "epigraph_agent_prompt_history_blob",
        "public.epigraph_agent_prompt_history_blob(uuid, bytea)",
        true,
    ),
    // 345: the hypothesis promote route calls it on the request DSN in the
    // promotion's transaction; without the grant every promotion is 42501
    // (answered 403 after the status write, and rolled back).
    (
        "epigraph_promote_hypothesis_factors",
        "public.epigraph_promote_hypothesis_factors(uuid)",
        true,
    ),
    // 422: the hypothesis promote route calls it on the request DSN in the
    // promotion's transaction; without the grant every promotion is 42501
    // (answered 403 after the status write, and rolled back).
    (
        "epigraph_promote_hypothesis_bbas",
        "public.epigraph_promote_hypothesis_bbas(uuid)",
        true,
    ),
    // 267: every edge withdrawal on the application role
    // (`EdgeRepository::withdraw_edge_bbas_conn`) asks it first, so a
    // missing grant is 42501 on every edge retract, delete and rewire.
    (
        "epigraph_edge_bbas_keyed",
        "public.epigraph_edge_bbas_keyed(uuid)",
        true,
    ),
    // 356: the declared agent scope verbs are maintenance-only. An app grant
    // would let the request DSN declare or end an agent's write scopes (the
    // record the enforcing doors will read), and the body's own session
    // check is defence in depth, not the boundary.
    (
        "epigraph_agent_scope_grant",
        "public.epigraph_agent_scope_grant(uuid, uuid, text, text, timestamptz, timestamptz, uuid)",
        false,
    ),
    (
        "epigraph_agent_scope_revoke",
        "public.epigraph_agent_scope_revoke(uuid, text)",
        false,
    ),
    // 360: the host asks it on the attestor's login; the application role
    // never does (an app grant would let a request DSN rebuild the role
    // roster one (role, agent) pair at a time).
    (
        "epigraph_role_owner_may_run",
        "public.epigraph_role_owner_may_run(uuid, uuid)",
        false,
    ),
    // 424: the identity attestor's read only (the host's registration
    // login); the application role never asks it. An app grant would let a
    // request DSN turn any prompt-file key into its stored frame, around the
    // group scoping of the prompt-history reads.
    (
        "epigraph_agent_prompt_stored_frame",
        "public.epigraph_agent_prompt_stored_frame(bytea, bytea)",
        false,
    ),
    // 362: the write-scope re-provision verbs are maintenance-only. An app
    // grant would let the request DSN widen every active writing client's
    // scopes and live refresh chains (or strip them again through the
    // reverse); the bodies' session check is defence in depth.
    (
        "epigraph_reprovision_write_scopes",
        "public.epigraph_reprovision_write_scopes(text[], text, jsonb)",
        false,
    ),
    (
        "epigraph_reprovision_write_scopes_reverse",
        "public.epigraph_reprovision_write_scopes_reverse(uuid, text[], text[], text[], text[], jsonb, text, jsonb)",
        false,
    ),
    // 370: the declared agent scope check is EXECUTE for its owner only (an
    // app grant would let a request DSN ask about any agent's scopes); the
    // row doors call the principal-bound wrapper on the application role's
    // statements, so a missing grant there is 42501 on every armed agent
    // evidence, edge and label write.
    (
        "epigraph_require_agent_scope",
        "public.epigraph_require_agent_scope(uuid, uuid, text)",
        false,
    ),
    (
        "epigraph_require_session_agent_scope",
        "public.epigraph_require_session_agent_scope(uuid, text)",
        true,
    ),
    // 371: the identity-link verbs and reader are called on the request DSN
    // (the admin routes and tools, the agent card and find_agent); without the
    // grant every link is 42501 and every card read fails. The admin gate they
    // share is internal: an app grant would only let a session ask whether it
    // is a custodian.
    (
        "epigraph_link_agent_identity",
        "public.epigraph_link_agent_identity(uuid, uuid, text)",
        true,
    ),
    (
        "epigraph_unlink_agent_identity",
        "public.epigraph_unlink_agent_identity(uuid, text)",
        true,
    ),
    (
        "epigraph_agent_identity_links_of",
        "public.epigraph_agent_identity_links_of(uuid[])",
        true,
    ),
    (
        "epigraph_agent_identity_link_admin",
        "public.epigraph_agent_identity_link_admin()",
        false,
    ),
    // 556: called on the request DSN (the admin route and tool); without the
    // grant every correction is 42501.
    (
        "epigraph_correct_author_name",
        "public.epigraph_correct_author_name(uuid, text, text)",
        true,
    ),
    // 375: the claims embedding outbox's trigger function. Fired by its
    // trigger on every role's claim insert (a trigger's firing checks no
    // EXECUTE); no role calls it, and EXECUTE is revoked from PUBLIC.
    (
        "epigraph_enqueue_claim_embedding",
        "public.epigraph_enqueue_claim_embedding()",
        false,
    ),
    // 480: the same, for a claim an UPDATE makes embeddable again. Fired by its
    // trigger only.
    (
        "epigraph_enqueue_claim_embedding_on_return",
        "public.epigraph_enqueue_claim_embedding_on_return()",
        false,
    ),
    // 376: correcting a paper's document key, or marking it unresolved, is a
    // maintenance act; an app grant would let the request DSN move any
    // paper's key (the lookup ingest finds a paper and its licence by).
    (
        "epigraph_correct_paper_doi",
        "public.epigraph_correct_paper_doi(uuid, text, text)",
        false,
    ),
    (
        "epigraph_mark_paper_key_unresolved",
        "public.epigraph_mark_paper_key_unresolved(uuid, text)",
        false,
    ),
    // 376: the audited title and journal correction is a maintenance act
    // too; an app grant would let the request DSN write an operator's audit
    // row for its own edit.
    (
        "epigraph_correct_paper_metadata",
        "public.epigraph_correct_paper_metadata(uuid, text, text, text)",
        false,
    ),
    // 379: `decompose_claims --as-agent` asks it on the application login.
    // Without the grant every such run errors (42501) on its first selection.
    // It answers only a writer of the parent, one bit.
    (
        "epigraph_decomposition_exists",
        "public.epigraph_decomposition_exists(uuid, uuid)",
        true,
    ),
    // 386: the belief recompute queue's enqueue triggers. Fired by their
    // triggers on every role's BBA and edge writes (a trigger's firing checks
    // no EXECUTE); no role calls them, and EXECUTE is revoked from PUBLIC.
    (
        "epigraph_enqueue_belief_recompute_bbas",
        "public.epigraph_enqueue_belief_recompute_bbas()",
        false,
    ),
    (
        "epigraph_enqueue_belief_recompute_edges",
        "public.epigraph_enqueue_belief_recompute_edges()",
        false,
    ),
    // 387: the anonymous enrollment page's anchor confirmation calls all four
    // on the request DSN, keyed by the enrollment id (the ceremony's
    // capability, as 124's ceremony definers are); without the grant every
    // anchored enrollment fails (42501) and nothing is admitted.
    (
        "epigraph_enrollment_pending",
        "public.epigraph_enrollment_pending(uuid)",
        true,
    ),
    (
        "epigraph_set_passkey_enrollment_pending",
        "public.epigraph_set_passkey_enrollment_pending(uuid, bytea, jsonb, uuid, text, boolean)",
        true,
    ),
    (
        "epigraph_set_enrollment_anchor_challenge",
        "public.epigraph_set_enrollment_anchor_challenge(uuid, jsonb)",
        true,
    ),
    (
        "epigraph_admit_pending_passkey_enrollment",
        "public.epigraph_admit_pending_passkey_enrollment(uuid, bigint, jsonb, jsonb)",
        true,
    ),
    // 392: the operator-team row-security policies on evidence, edges,
    // BBAs, frames, combined beliefs, divergences and claims call it on the
    // application login. Without the grant those application-role writes
    // can error (42501), an outage of the write paths, not the arm quietly off.
    (
        "epigraph_session_operator_teams",
        "public.epigraph_session_operator_teams(text[])",
        true,
    ),
    // 393: the recall theme leg and the diverse shortlists ask it on the
    // application login. Without the grant every such read errors (42501).
    // It answers one bit per theme, never a count.
    (
        "epigraph_theme_centroid_servable",
        "public.epigraph_theme_centroid_servable(uuid, boolean, uuid[])",
        true,
    ),
    // 396: the MCP tool narrow_claims and POST /api/v1/claims/narrow call the
    // act on the request DSN; without the grant every narrowing is 42501. The
    // three helpers are called only by the act: an application-callable one
    // would answer "does agent X read group G" (a roster oracle) or count a
    // group's readers.
    (
        "epigraph_narrow_claims",
        "public.epigraph_narrow_claims(uuid[], text, text)",
        true,
    ),
    // 545: share_claims_with_team and narrow_claims (MCP and REST) lock the plans
    // that run their claims through it.
    (
        "epigraph_lock_workflows_for_audience_change",
        "public.epigraph_lock_workflows_for_audience_change(uuid[])",
        true,
    ),
    // 545: narrow_claims (MCP and REST) reads the links it judges by before it
    // waits for a lock. It answers hashed ids, for ends the session reads.
    (
        "epigraph_links_before_take_back",
        "public.epigraph_links_before_take_back(uuid[], uuid[])",
        true,
    ),
    // 545: asked by epigraph_narrow_claims only.
    (
        "epigraph_take_back_built_on",
        "public.epigraph_take_back_built_on(uuid, uuid, timestamptz, uuid[])",
        false,
    ),
    // 524: share_claims_with_team and narrow_claims (MCP and REST) call the two
    // acts, and read the plan, on the request DSN. The plan function reads as
    // its caller.
    (
        "epigraph_share_workflow_rows",
        "public.epigraph_share_workflow_rows(uuid[], uuid, text)",
        true,
    ),
    (
        "epigraph_return_workflow_rows",
        "public.epigraph_return_workflow_rows(uuid[], text)",
        true,
    ),
    // 568: publicize_claims (MCP and REST) calls it on the request DSN when it
    // names a workflow.
    (
        "epigraph_publicize_workflow_rows",
        "public.epigraph_publicize_workflow_rows(uuid[], text)",
        true,
    ),
    (
        "epigraph_workflow_plan_claims",
        "public.epigraph_workflow_plan_claims(uuid[])",
        true,
    ),
    (
        "epigraph_reads_group",
        "public.epigraph_reads_group(uuid, uuid)",
        false,
    ),
    (
        "epigraph_narrowing_readers_losing",
        "public.epigraph_narrowing_readers_losing(boolean, uuid, uuid)",
        false,
    ),
    (
        "epigraph_narrowing_built_on",
        "public.epigraph_narrowing_built_on(uuid, uuid, timestamptz)",
        false,
    ),
    // 404: the frame-tier enqueue trigger. Fired by its trigger on every
    // role's frame writes (a trigger's firing checks no EXECUTE); no role
    // calls it, and EXECUTE is revoked from PUBLIC.
    (
        "epigraph_enqueue_belief_recompute_frame",
        "public.epigraph_enqueue_belief_recompute_frame()",
        false,
    ),
    // 406: called only from the papers narrowing guard, on a privileged
    // session; an app grant would let the request DSN count references to any
    // paper, a private one's included.
    (
        "epigraph_paper_foreign_references",
        "public.epigraph_paper_foreign_references(uuid, uuid)",
        false,
    ),
    // 475: called only from the agents narrowing guard and `scope-authors`, on
    // a maintenance session; an app grant would let the request DSN ask what
    // any agent has done, or how many rows name it, private ones included.
    (
        "epigraph_agent_principal_reason",
        "public.epigraph_agent_principal_reason(uuid)",
        false,
    ),
    (
        "epigraph_agent_foreign_references",
        "public.epigraph_agent_foreign_references(uuid, uuid)",
        false,
    ),
    // 406: called only from the two widening acts' maintenance-owned frames;
    // an app grant would let the request DSN widen any group's paper.
    (
        "epigraph_widen_act_papers",
        "public.epigraph_widen_act_papers(uuid[], uuid[], uuid, text, text)",
        false,
    ),
    // 406: a merged paper's old id resolves through it on the request DSN,
    // for a caller who may read both rows.
    (
        "epigraph_paper_merged_into",
        "public.epigraph_paper_merged_into(uuid)",
        true,
    ),
    // 406: reverting a merge is a maintenance act; an app grant would let the
    // request DSN move a public paper's edges back onto a group's row.
    (
        "epigraph_revert_paper_merge",
        "public.epigraph_revert_paper_merge(uuid, text)",
        false,
    ),
    // 476: called only from the paper step's maintenance-owned frame; an app
    // grant would let the request DSN widen any group's author record.
    (
        "epigraph_widen_act_authors",
        "public.epigraph_widen_act_authors(uuid[], uuid[], uuid[], uuid, text, text)",
        false,
    ),
    // 476: a merged author's old id resolves through it on the request DSN,
    // for a caller who may read both rows.
    (
        "epigraph_agent_merged_into",
        "public.epigraph_agent_merged_into(uuid)",
        true,
    ),
    // 476: merging two author records by name and reverting a merge are
    // maintenance acts; an app grant would let the request DSN re-point the
    // edges of any author record.
    (
        "epigraph_merge_authors",
        "public.epigraph_merge_authors(uuid, uuid, text)",
        false,
    ),
    (
        "epigraph_revert_agent_merge",
        "public.epigraph_revert_agent_merge(uuid, text)",
        false,
    ),
    // 410: the custodial frame delete. A maintenance verb (`delete-frames`);
    // the request DSN must never delete frames for a custodian.
    (
        "epigraph_custodial_delete_frames",
        "public.epigraph_custodial_delete_frames(uuid, uuid[], text, jsonb)",
        false,
    ),
    // 417: the factor mint, called only from 217's edge trigger and 417's
    // candidate-commit trigger (EXECUTE revoked from PUBLIC); an app grant
    // would let the request DSN mint a factor for any edge row it can name.
    (
        "epigraph_mint_edge_factor",
        "public.epigraph_mint_edge_factor(public.edges)",
        false,
    ),
    // 421: a provenance row's record lookup, called only from 421's stamp
    // (EXECUTE revoked from PUBLIC); an app grant would let the request DSN
    // read the pair of any record it can name, private or not.
    (
        "epigraph_provenance_record_tenancy",
        "public.epigraph_provenance_record_tenancy(text, uuid)",
        false,
    ),
    // 431: the team-scoped authority read is the request DSN's (the route
    // calls it on the caller's stamped connection); registering and revoking
    // a reader are maintenance acts.
    (
        "epigraph_team_authority",
        "public.epigraph_team_authority(uuid, uuid)",
        true,
    ),
    (
        "epigraph_register_team_authority_reader",
        "public.epigraph_register_team_authority_reader(uuid, text)",
        false,
    ),
    (
        "epigraph_revoke_team_authority_reader",
        "public.epigraph_revoke_team_authority_reader(uuid, text)",
        false,
    ),
    // 450: the event list and the webhook fan-out call it as the request DSN;
    // without EXECUTE every event read fails (42501).
    (
        "epigraph_edge_tenancy_by_ids",
        "public.epigraph_edge_tenancy_by_ids(uuid[])",
        true,
    ),
    // 452: the readable-set epoch bump is reached only from its maintenance-
    // owned triggers; an app grant would let the request DSN mark any group's
    // stored aggregates stale.
    (
        "epigraph_readable_set_bump",
        "public.epigraph_readable_set_bump(uuid[], uuid[])",
        false,
    ),
    // 504: the API's gauge sampler calls it as the request DSN; without
    // EXECUTE the gauge shows -1, not measured. It answers one number for the
    // instance.
    (
        "epigraph_groups_reseal_overdue",
        "public.epigraph_groups_reseal_overdue()",
        true,
    ),
    // 538: the event routes and MCP `list_events` call both as the request DSN;
    // without EXECUTE every snapshot and every `after` page fails (42501).
    (
        "epigraph_events_latest_version",
        "public.epigraph_events_latest_version()",
        true,
    ),
    (
        "epigraph_event_log_bounds",
        "public.epigraph_event_log_bounds(xid8, bigint, uuid)",
        true,
    ),
    // 555: publicize and share call it as the request DSN; without EXECUTE both
    // acts fail (42501). It answers for holders the session writes, over rows it
    // reads.
    (
        "epigraph_unfollowed_feeders",
        "public.epigraph_unfollowed_feeders(uuid[], uuid[])",
        true,
    ),
];

/// The registered signatures whose installing migration is not the one
/// [`DEFERRED_DEFINER_FUNCTIONS`] gives for their name: overloads added later,
/// and functions that register does not hold.
const GRANT_SIGNATURE_VERSIONS: &[(&str, i64)] = &[
    ("public.epigraph_lockdown_privileged()", 118),
    (
        "public.epigraph_grant_role(text, uuid, timestamp with time zone, timestamp with time zone, uuid, text, uuid)",
        130,
    ),
    (
        "public.epigraph_end_role_assignment(uuid, text, uuid)",
        130,
    ),
    (
        "public.epigraph_record_custodial_act(uuid, uuid, text, text, uuid, jsonb, uuid)",
        130,
    ),
    (
        "public.epigraph_create_passkey_enrollment(uuid, text, text, uuid)",
        130,
    ),
    ("public.epigraph_link_operator_body(uuid, uuid, jsonb)", 161),
    (
        "public.epigraph_bind_group_role(text, uuid, text, text, text)",
        179,
    ),
    (
        "public.epigraph_define_group_role(text, text, uuid, text, text, text)",
        179,
    ),
    (
        "public.epigraph_oauth_client_approve(uuid, text[], uuid, uuid)",
        348,
    ),
    (FRAME_PURGER_DEFINER, 410),
    (
        "public.epigraph_share_claims_with_team(uuid[], uuid, text, boolean)",
        456,
    ),
    ("public.epigraph_workflow_plan_claims(uuid[])", 524),
];

/// The migration that installs a registered signature.
fn grant_signature_version(signature: &str) -> Option<i64> {
    if let Some((_, version)) = GRANT_SIGNATURE_VERSIONS
        .iter()
        .find(|(s, _)| *s == signature)
    {
        return Some(*version);
    }
    let name = signature.strip_prefix("public.")?.split('(').next()?;
    DEFERRED_DEFINER_FUNCTIONS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, version)| *version)
}

/// The role the servers' request path connects as.
const APP_ROLE: &str = "epigraph_app";

/// The EXECUTE grants to `epigraph_app` of the definers in
/// [`OPERATOR_FUNCTION_GRANTS`] (those of 077, 106, 107 and 118, then every deferred
/// definer from 161 on that is not a trigger), which the ownership check above
/// does not see. Returns the number of failing checks.
///
/// # Why this is its own check
///
/// [`verify_definer_ownership`] proves each body is OWNED by a maintenance
/// member. It says nothing about who may CALL it, and for 107 both directions
/// matter:
///
/// * the two READS (`epigraph_operator_actor`, `epigraph_operator_of_author`)
///   must be EXECUTE-able by `epigraph_app`. `default_decl_for_author` calls the
///   actor read on EVERY claim write, so a missing grant is not a feature
///   quietly off — it is `42501` on every app-DSN claim write, an outage. 107
///   grants it inside `IF EXISTS (… 'epigraph_app')`, so a cluster where the app
///   role is provisioned AFTER 107 ran carries no grant, and the ownership check
///   still passes green (review finding F8). The third read,
///   `epigraph_operates_agents`, is refusal-only, and the HTTP listener's guard
///   calls it on every tool call and fails CLOSED, so a missing grant there
///   refuses every HTTP call: the same class of outage.
/// * the LINK functions (`epigraph_link_operator`,
///   `epigraph_link_retired_agent`, 116's `epigraph_link_retired_shared_signer`)
///   must NOT be. A grant there lets the request
///   DSN record operator links, which is the whole of 107's trust basis.
/// * every later entry carries its own note in the register: a `true` one
///   names the request path that calls it (and fails 42501 without the
///   grant), a `false` one what an app grant would let the request DSN do.
///   The FAIL lines below are worded for any entry, and point there.
///
/// Each function is checked only when it exists. An absent one FAILS when
/// `_sqlx_migrations` records the migration that installs its signature
/// ([`grant_signature_version`]) and is announced by a NOTE when it does not
/// (the same deferral as [`DEFERRED_DEFINER_FUNCTIONS`]). With no
/// `epigraph_app` on the cluster the whole check is one failure: none of the grants
/// could be read, and the role's migrations granted it nothing.
async fn verify_operator_function_grants(pool: &PgPool) -> anyhow::Result<usize> {
    verify_function_grants_to(pool, APP_ROLE).await
}

/// [`verify_operator_function_grants`] for a named role, so a test can ask about
/// one that does not exist (roles are cluster-wide).
async fn verify_function_grants_to(pool: &PgPool, app_role: &str) -> anyhow::Result<usize> {
    let app_exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)")
            .bind(app_role)
            .fetch_one(pool)
            .await?;
    if !app_exists {
        eprintln!(
            "FAIL: role '{app_role}' does not exist, so none of the {} EXECUTE checks on the \
             request path's definers ran, nor migration 166's role-holder write check. Each \
             migration grants to the role only when it exists. Provision the role (docs/deploy.md) \
             and re-run verify, which then names each grant to re-issue.",
            OPERATOR_FUNCTION_GRANTS.len()
        );
        return Ok(1);
    }
    let mut conn = pool.acquire().await?;
    let mut failures = 0usize;
    for (name, signature, app_must_execute) in OPERATOR_FUNCTION_GRANTS {
        // Presence by SIGNATURE, not by name: a name can exist through an
        // older overload while the registered signature is installed by a
        // migration not applied yet (179's text overloads beside 165's
        // boolean verbs), and `has_function_privilege` RAISES on a signature
        // it cannot resolve, which would abort this pre-flight.
        let present: bool = sqlx::query_scalar("SELECT to_regprocedure($1) IS NOT NULL")
            .bind(signature)
            .fetch_one(&mut *conn)
            .await?;
        if !present {
            if let Some(version) = grant_signature_version(signature) {
                if migration_recorded(&mut conn, version).await? {
                    failures += 1;
                    eprintln!("FAIL: {signature} {}", absent_although_recorded(version));
                    continue;
                }
            }
            let name_exists: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_proc p
                                  JOIN pg_namespace n ON n.oid = p.pronamespace
                                 WHERE n.nspname = 'public' AND p.proname = $1)",
            )
            .bind(name)
            .fetch_one(&mut *conn)
            .await?;
            if name_exists {
                eprintln!(
                    "NOTE: skipping the EXECUTE check for {signature}: public.{name} exists, but \
                     not with that signature (the migration that installs it is not applied \
                     yet, or the register drifted). That signature is UNCHECKED, not passing."
                );
            } else {
                eprintln!(
                    "NOTE: skipping the EXECUTE check for {signature}: the function does not \
                     exist on this database (the migration that installs it is not applied \
                     yet, or a later one dropped it). Until it exists this grant is \
                     UNCHECKED, not passing."
                );
            }
            continue;
        }
        let app_can: bool = sqlx::query_scalar("SELECT has_function_privilege($1, $2, 'EXECUTE')")
            .bind(app_role)
            .bind(signature)
            .fetch_one(&mut *conn)
            .await?;
        if app_can != *app_must_execute {
            failures += 1;
            if *app_must_execute {
                eprintln!(
                    "FAIL: {app_role} cannot EXECUTE {signature}. Its migration grants it only \
                     when the role exists, so a cluster where {app_role} was provisioned after \
                     that migration ran carries no grant, and the request-DSN path that calls \
                     it fails with 42501 (for 107's actor read, every claim write; the entry's \
                     note in OPERATOR_FUNCTION_GRANTS names the caller). Re-issue: GRANT \
                     EXECUTE ON FUNCTION {signature} TO {app_role};"
                );
            } else {
                eprintln!(
                    "FAIL: {app_role} CAN EXECUTE {signature}, a definer only maintenance may \
                     call. The request DSN could then perform its act itself (for 107's link \
                     functions, record operator links, the whole of 107's trust basis; the \
                     entry's note in OPERATOR_FUNCTION_GRANTS says what it allows). Re-issue: \
                     REVOKE EXECUTE ON FUNCTION {signature} FROM PUBLIC, {app_role};"
                );
            }
        }
    }
    Ok(failures)
}

/// Count rows still owned by the world group on `table`.
///
/// **The world group ONLY, which is narrower than "carries no real owner".** 062
/// names two sentinels and 074's seed arm produces the other one, so a
/// seed-stamped row is not counted here. Left as-is deliberately for the generic
/// tier-A census: seed-owned rows that no repair in this binary can move would
/// turn the gate red with nothing to run.
async fn residual(pool: &PgPool, table: &str) -> anyhow::Result<i64> {
    Ok(sqlx::query_scalar(&format!(
        "SELECT count(*) FROM {table} WHERE owner_group_id = $1"
    ))
    .bind(WORLD)
    .fetch_one(pool)
    .await?)
}

/// World-owned rows of `table` that SHOULD have moved under `mode`.
///
/// * `None` / `operator`: every world-owned row ([`residual`], the strict
///   check).
/// * `platform`: a world-owned claim counts only if its origin author
///   ([`claim_author_sql`]) holds a LIVE link to a registered human or is
///   one; a world-owned derived row only
///   if its claim is no longer world-owned (it should have followed); an
///   agent-keyed row only if its agent is live-linked. The rest is the platform
///   corpus, by decision.
async fn residual_for(
    pool: &PgPool,
    table: &str,
    mode: Option<LegacyOwner>,
) -> anyhow::Result<i64> {
    if mode != Some(LegacyOwner::Platform) {
        return residual(pool, table).await;
    }
    let extra = match table {
        "claims" => author_filter(LegacyOwner::Platform, &claim_author_sql("t")),
        "recall_events" => author_filter(LegacyOwner::Platform, "t.agent_id"),
        t if t == "evidence" || CLAIM_DERIVED.contains(&t) => {
            "EXISTS (SELECT 1 FROM claims c WHERE c.id = t.claim_id AND c.owner_group_id <> $1)"
                .to_string()
        }
        _ => "TRUE".to_string(),
    };
    Ok(sqlx::query_scalar(&format!(
        "SELECT count(*) FROM {table} t WHERE t.owner_group_id = $1 AND {extra}"
    ))
    .bind(WORLD)
    .fetch_one(pool)
    .await?)
}

/// The deploy pre-flight. Returns the number of FAILING checks.
///
/// Live counts, per plan §3 (ops F16): the `SECURITY DEFINER` ownership
/// precondition, world-owned claims, world-owned evidence, non-public
/// `ownership` rows that map to a still-public claim or carry no ledger row,
/// world-owned edges touching a non-public endpoint, and a per-entity residual
/// over the rest. Offending ids are PRINTED, because a guard that says "3 rows
/// are wrong" and not which ones cannot be acted on.
///
/// The instance-wide registries ([`INSTANCE_WIDE_REGISTRIES`]: `frames`,
/// `contexts`, `perspectives`, `communities`) are exempt from the residual check
/// for the reason `settle_remaining` documents: a `('public', world)` row on
/// those tables is a correct declaration, not an undeclared one. `edges` is exempt from the
/// blanket residual but gets the sharper endpoint predicate instead.
/// No NON-superuser maintenance role may CREATE in schema `public` (review
/// cp3: SEC-03).
///
/// Every definer is owned by `epigraph_maintenance`, migration 125's recorder
/// gate (`epigraph_elevated_access_ready()`, shipped answering false) among
/// them. `CREATE OR REPLACE FUNCTION` needs CREATE on the schema AND ownership,
/// and a member of the owning role has the ownership half, so a maintenance
/// login that may CREATE in `public` can open the gate (or rewrite the
/// liveness test) with one statement before the per-access recorder exists.
/// The barrier is therefore this ACL, not ownership: PUBLIC holds no CREATE on
/// `public` by default since PostgreSQL 15, but a cluster upgraded from an
/// older default keeps the old grant. A superuser is not checked: no ACL binds
/// it, which is why the maintenance DSN must not be the superuser either
/// (`docs/deploy.md`, the 126 section).
async fn verify_no_maintenance_create_on_public(pool: &PgPool) -> anyhow::Result<usize> {
    let role_exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)")
            .bind(MAINTENANCE_ROLE)
            .fetch_one(pool)
            .await?;
    if !role_exists {
        // `verify_definer_ownership` already failed on the missing role.
        return Ok(0);
    }
    let public_may_create: bool =
        sqlx::query_scalar("SELECT has_schema_privilege('public', 'public', 'CREATE')")
            .fetch_one(pool)
            .await?;
    let offenders: Vec<String> = sqlx::query_scalar(
        "SELECT r.rolname::text FROM pg_roles r
          WHERE NOT r.rolsuper
            AND pg_has_role(r.oid, $1, 'MEMBER')
            AND has_schema_privilege(r.oid, 'public', 'CREATE')
          ORDER BY 1",
    )
    .bind(MAINTENANCE_ROLE)
    .fetch_all(pool)
    .await?;
    if offenders.is_empty() {
        return Ok(0);
    }
    eprintln!(
        "FAIL: non-superuser role(s) {offenders:?} (members of '{MAINTENANCE_ROLE}') hold CREATE \
         on schema public{}. A member of the role that owns every definer, migration 125's \
         recorder gate included, needs only that privilege to replace one, so an operator \
         statement on the maintenance DSN could open elevation before the per-access recorder \
         exists. Revoke it: {}.",
        if public_may_create {
            " (through PUBLIC: the pre-PostgreSQL-15 default, kept by an upgraded cluster)"
        } else {
            ""
        },
        if public_may_create {
            "REVOKE CREATE ON SCHEMA public FROM PUBLIC".to_string()
        } else {
            format!(
                "REVOKE CREATE ON SCHEMA public FROM {}",
                offenders.join(", ")
            )
        }
    );
    Ok(1)
}

/// 251 (backlog 6bdac68f): `epigraph_bba_guard_owner`, the NOLOGIN owner of
/// the retracted-BBA grant ledger, is reachable by no role and owns only the
/// ledger's three functions, and only it can write the ledger. The migration
/// refuses to apply otherwise, but a grant made AFTER it (a role granted the
/// owner, ADMIN OPTION on it, a CREATEROLE role, `pg_write_all_data` or a
/// direct privilege on the ledger given to a login, a trigger on the ledger)
/// silently reopens what it closed: a login that can act as the owner, or
/// write the ledger, deletes or un-retracts a retracted BBA with no record.
/// Every fault `epigraph_bba_guard_owner_faults()` names is a failure. Skipped
/// (with a NOTE) before 251.
async fn verify_bba_guard_owner(pool: &PgPool) -> anyhow::Result<usize> {
    let applies: bool = sqlx::query_scalar(
        "SELECT to_regprocedure('public.epigraph_bba_guard_owner_faults()') IS NOT NULL",
    )
    .fetch_one(pool)
    .await?;
    if !applies {
        eprintln!(
            "NOTE: skipping the retracted-BBA ledger check — migration 251 has not been \
             applied, so public.epigraph_bba_guard_owner_faults() does not exist."
        );
        return Ok(0);
    }
    let faults: Vec<String> =
        sqlx::query_scalar("SELECT unnest(public.epigraph_bba_guard_owner_faults())")
            .fetch_all(pool)
            .await?;
    for fault in &faults {
        eprintln!(
            "FAIL: retracted-BBA ledger: {fault}. Only the ledger's three functions may act as \
             {LEDGER_OWNER_ROLE} or write public.mass_function_purge_grants; while this holds, \
             a session that can deletes or un-retracts a retracted BBA with no record. Remove \
             the membership, attribute, privilege or object named (docs/deploy.md, the 251 row)."
        );
    }
    Ok(faults.len())
}

/// 166: every public table the application role can write carries the
/// role-holder write check (`role_agent_write_check`, a BEFORE ... FOR EACH
/// STATEMENT trigger) on INSERT, UPDATE, DELETE and TRUNCATE, except
/// `security_events`' INSERT (an actor's own audit record). The migration
/// installs it on the set it measures when it runs; a table handed to the
/// application role AFTER that (a later grant, a default privilege, a table
/// created by hand) carries none, and an attached agent writes it freely in
/// its role's gap. Skipped on a database without the check (before 166), and
/// without the application role, whose absence [`verify_operator_function_grants`]
/// has already failed.
async fn verify_role_holder_write_check_coverage(pool: &PgPool) -> anyhow::Result<usize> {
    let applies: bool = sqlx::query_scalar(
        "SELECT to_regprocedure('public.epigraph_role_agent_write_check()') IS NOT NULL \
            AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app')",
    )
    .fetch_one(pool)
    .await?;
    if !applies {
        return Ok(0);
    }
    // tgtype bits: ROW 1, BEFORE 2, INSERT 4, DELETE 8, UPDATE 16, TRUNCATE 32.
    let uncovered: Vec<(String, i32, i32)> = sqlx::query_as(
        "WITH writable AS (
             SELECT c.oid, c.relname::text AS t
               FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
              WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
                AND (has_table_privilege('epigraph_app', c.oid, 'INSERT')
                     OR has_table_privilege('epigraph_app', c.oid, 'UPDATE')
                     OR has_table_privilege('epigraph_app', c.oid, 'DELETE')
                     OR EXISTS (SELECT 1 FROM pg_attribute a
                                 WHERE a.attrelid = c.oid AND a.attnum > 0
                                   AND NOT a.attisdropped
                                   AND (has_column_privilege('epigraph_app', c.oid,
                                                             a.attnum, 'INSERT')
                                        OR has_column_privilege('epigraph_app', c.oid,
                                                                a.attnum, 'UPDATE'))))),
         covered AS (
             SELECT t.tgrelid, bit_or(t.tgtype::int & 60) AS bits
               FROM pg_trigger t
              WHERE NOT t.tgisinternal AND t.tgenabled <> 'D'
                AND t.tgfoid = 'public.epigraph_role_agent_write_check()'::regprocedure
                AND (t.tgtype & 3) = 2
              GROUP BY 1),
         judged AS (
             SELECT w.t, COALESCE(c.bits, 0) AS bits,
                    CASE WHEN w.t = 'security_events' THEN 56 ELSE 60 END AS needs
               FROM writable w LEFT JOIN covered c ON c.tgrelid = w.oid)
         SELECT t, bits, needs FROM judged WHERE bits & needs <> needs ORDER BY t",
    )
    .fetch_all(pool)
    .await?;
    if uncovered.is_empty() {
        return Ok(0);
    }
    let listed: Vec<String> = uncovered
        .iter()
        .map(|(t, bits, needs)| format!("{t} (covers {bits}, needs {needs})"))
        .collect();
    eprintln!(
        "FAIL: {} table(s) the application role can write carry no complete role-holder write \
         check (migration 166; INSERT 4, DELETE 8, UPDATE 16, TRUNCATE 32): {}. An agent \
         attached to a role writes them freely while no human holds the role. Re-run 166's \
         trigger-install DO block on the migration DSN (it measures the catalog), or for each: \
         CREATE TRIGGER role_agent_write_check BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON \
         public.<table> FOR EACH STATEMENT EXECUTE FUNCTION \
         public.epigraph_role_agent_write_check().",
        uncovered.len(),
        listed.join(", ")
    );
    Ok(1)
}

async fn verify(pool: &PgPool, mode: Option<LegacyOwner>) -> anyhow::Result<usize> {
    let mut failures = 0usize;

    failures += verify_definer_ownership(pool).await?;
    failures += verify_dedicated_definer_owners(pool).await?;
    failures += verify_operator_link_retirer_isolation(&mut *pool.acquire().await?).await?;
    failures += verify_frame_purger(&mut *pool.acquire().await?).await?;
    failures += verify_identity_attestor_isolation(&mut *pool.acquire().await?).await?;
    failures += verify_operator_function_grants(pool).await?;
    failures += verify_no_maintenance_create_on_public(pool).await?;
    failures += verify_role_holder_write_check_coverage(pool).await?;
    failures += verify_bba_guard_owner(pool).await?;

    // A4. NOT the plan's rationale: an earlier revision of this comment said
    // "the derivation is total, because claims.agent_id is NOT NULL". NOT NULL
    // does not imply RESOLVABLE — `claims.agent_id` has no foreign key to
    // `agents`, so a dangling author yields no personal group and the claim is
    // deliberately left world-owned rather than mis-stamped. THIS check is what
    // catches that, by counting rather than by reasoning.
    let platform = mode == Some(LegacyOwner::Platform);
    let world_claims = residual_for(pool, "claims", mode).await?;
    if world_claims > 0 {
        failures += 1;
        eprintln!("FAIL: {world_claims} claims still owned by the world group.");
        if !platform {
            print_offenders(pool, "claims").await?;
        }
    }
    if platform {
        let corpus = residual(pool, "claims").await? - world_claims;
        eprintln!(
            "REPORT: {corpus} world-owned claim(s) form the platform corpus \
             (--legacy-owner platform: authors retired-linked or unlinked, and no human \
             operator; not a failure)."
        );
    }

    let world_evidence = residual_for(pool, "evidence", mode).await?;
    if world_evidence > 0 {
        failures += 1;
        eprintln!("FAIL: {world_evidence} evidence rows still owned by the world group.");
        if !platform {
            print_offenders(pool, "evidence").await?;
        }
    }

    // Two `ownership` checks lived here until PR-22: a non-public row whose
    // claim was still public (`untranscribed`), and a non-public row with no
    // `tenancy_transcription_log` entry (`unlogged`). Migration 084 retires the
    // table. ONLY ONE OF THE TWO MOVED, AND THIS SAYS SO RATHER THAN IMPLYING
    // BOTH DID.
    //
    // `unlogged` IS migration 084's pre-flight (2) — superseded exactly, then
    // STRENGTHENED: the pre-flight additionally requires the ledger entry to
    // record the partition the row currently holds, because the ledger is
    // `node_id PRIMARY KEY` overwritten on every firing and a presence-only
    // check is satisfied by a stale entry. That gate did not disappear; it moved
    // into the statement that does the destructive thing, where an operator
    // cannot skip it.
    //
    // `untranscribed` HAS NO COUNTERPART IN 084 AND DELIBERATELY GETS NONE. As a
    // third pre-flight it would false-positive on a legitimate declassification,
    // which leaves a stale non-public `ownership` row behind by design. A node
    // can therefore satisfy pre-flight (2) while its claim never actually landed
    // non-public, and 084 will not refuse. That check is carried by DEPLOY ORDER
    // instead — `docs/deploy.md` steps 1-2 require running this binary and
    // confirming `verify` exits 0 on the release that STILL HAS this check,
    // before 084 is applied. An operator who skips step 2 loses a check that
    // used to exist.

    // `edges` is NOT blanket-exempt. A world-owned edge is legitimate exactly
    // when BOTH its endpoints are public — that is 070 arm (b)'s
    // `sv = 'public' AND tv = 'public'` branch, and it is a checkable predicate
    // rather than a reason to skip the table. An earlier revision skipped
    // `edges` outright, which meant a mis-stamped edge passed the deploy
    // pre-flight whose exit code is supposed to be the gate.
    //
    // Every endpoint type the settle meets ([`MET_ENDPOINTS`]) is read, by the
    // settle's own statement with nothing written: a check that read fewer
    // types passed an edge the run itself would have re-stamped. Read from the
    // endpoints' own rows rather than through `epigraph_node_tenancy`, which
    // carries `REVOKE EXECUTE … FROM PUBLIC`: `verify` must be runnable by an
    // operator who is neither superuser nor the function owner. A type whose
    // arm this database's oracle does not have yet counts as public
    // ([`OracleArms`]), so this pre-flight still passes before the migration
    // that adds it.
    let arms = OracleArms::of(pool).await?;
    let WorldEdgeTotals {
        restamped: leaky_edges,
        dangling: leaky_dangling,
    } = settle_world_edges_with_private_endpoints(pool, arms, false).await?;
    if leaky_edges > 0 {
        failures += 1;
        eprintln!(
            "FAIL: {leaky_edges} world-owned edge(s) touch a non-public endpoint. \
             A ('public', world) edge onto a private node discloses that the node \
             exists and stands in a named relationship — 070 arm (b)'s meet must \
             have stamped it group-private. Remediation: a full \
             `epigraph-tenancy-backfill run --legacy-owner <decision>` re-stamps each \
             to its endpoints' meet."
        );
    }
    if leaky_dangling > 0 {
        failures += 1;
        eprintln!(
            "FAIL: {leaky_dangling} world-owned edge(s) with a non-public endpoint also name an \
             endpoint that no longer exists, so no UPDATE can re-stamp them \
             (`edges_validate_refs` refuses the write) and `run` skips them. Remediation: an \
             operator deletes each one (or restores its missing endpoint), then re-runs \
             `verify`."
        );
    }

    // The SECOND edge shape, and the one `leaky_edges` above structurally
    // cannot see: an edge whose endpoints are group-private in DIFFERENT groups
    // but which carries NO co-owner.
    //
    // WHY IT EXISTS AND WHY NOTHING REPAIRS IT. Migration 072 makes the
    // cross-group case expressible and both stamping arms write it from then
    // on, but 072 reconciles nothing that is already stored. A row can reach
    // this shape entirely under 070, with no cross-owner write: arm (b) stamps
    // an edge ('group', G) while both endpoints are in G, then one endpoint
    // moves to H. 070's arm (d) computed `ELSE NULL AS g` for that transition
    // and its `AND m.g IS NOT NULL` guard SKIPPED the row — 070's own header
    // calls that "stale-but-still-private is fail-closed, and 072 resolves it
    // properly with co_owner_group_id". 072 resolves it for FUTURE transitions.
    // For a row already in this shape, `Viewer::edge_predicate_fragment`'s
    // `co_owner_group_id IS NULL` disjunct short-circuits and the edge stays
    // visible to every member of G while naming H's private claim. The read
    // predicate is exactly as good as the stamp, and here the stamp is missing.
    //
    // Nor does a no-op `UPDATE claims` repair it: arm (d)'s firing gate is
    // `(ch.owner_group_id, ch.visibility) IS DISTINCT FROM (p.…)`, so an
    // UPDATE that changes no tenancy returns NULL before reaching the meet.
    //
    // So it is a PRE-FLIGHT obligation, checked here where the deploy gate is,
    // rather than a bulk UPDATE inside 072: 072 already holds ACCESS EXCLUSIVE
    // on `edges` for its ADD COLUMN, `lock_timeout` bounds acquisition and not
    // hold, and `edges_co_owner_shape` is enforced on new writes even though it
    // ships NOT VALID — so a full-table reconciliation there could raise 23514
    // mid-migration, record no sqlx row, and re-run on every restart. Plan
    // §6.5 puts this meet in `repos/privatization.rs::seal_boundary_edges`, a
    // BATCHED, RESUMABLE function scoped to `batch_ids`, which is PR-18's.
    //
    // Same endpoint types as `leaky_edges`, read the same way
    // (`endpoint_side_sql`): an edge between a workflow or paper private to G
    // and a claim private to H needs a co-owner as much as one between two
    // claims. A missing endpoint, and a type with no tenancy of its own,
    // contributes public (plan §6.5's rule).
    let stale_cross_group_edges: i64 = sqlx::query_scalar(&format!(
        "SELECT count(*) FROM edges e2 {s_side} {t_side}
          WHERE e2.co_owner_group_id IS NULL
            AND s.v = 'group' AND t.v = 'group' AND s.g <> t.g",
        s_side = endpoint_side_sql("source", "s", arms),
        t_side = endpoint_side_sql("target", "t", arms),
    ))
    .fetch_one(pool)
    .await?;
    if stale_cross_group_edges > 0 {
        failures += 1;
        eprintln!(
            "FAIL: {stale_cross_group_edges} edge(s) join two group-private \
             endpoints in DIFFERENT groups but carry no co_owner_group_id. \
             Each is visible to every member of its single owner group while \
             naming the other group's private node — migration 072 makes that \
             case expressible but does not reconcile rows stamped before it. \
             Remediation: re-fire the stamping arm by naming an endpoint column \
             in an UPDATE that changes nothing, e.g. \
             `UPDATE edges SET source_id = source_id WHERE co_owner_group_id IS NULL \
             AND validate_edge_reference(source_id, source_type) \
             AND validate_edge_reference(target_id, target_type);` \
             (the last two conditions leave out an edge whose endpoint no longer exists, which \
             no UPDATE can write) — PostgreSQL fires `UPDATE OF source_id` on column MENTION, not on \
             value change, so arm (b) re-runs and stamps the meet."
        );
    }

    // The THIRD edge shape (migration 258): an edge with a non-public frame,
    // context, perspective or community endpoint that is not on its
    // endpoints' meet. Before 258 the oracle met those endpoints as public,
    // so such an edge could be world-owned (readable by anyone, naming the
    // private registry row) or owned by its other endpoint's group alone;
    // 258's section 4 re-met every one, but a registry row re-tenanted after
    // it does not re-meet its edges by itself. Read from the endpoints' own
    // rows, as above, never through `epigraph_node_tenancy`.
    //
    // Below 258 the check is SKIPPED, and says so: this pre-flight runs before
    // the migrations of a release, and on a database whose oracle still meets
    // a registry row as public every edge onto a private one is off its meet
    // until 258's own re-meet runs. Read from the catalog (the oracle's body),
    // not from `_sqlx_migrations`, as the 086 gate does.
    let registry_met = registry_endpoints_met(pool).await?;
    let RegistryEdgeTotals {
        remet: registry_stale,
        held: registry_held,
        dangling: registry_dangling,
    } = if registry_met {
        registry_edge_totals(&registry_edge_remeet(pool, false).await?)
    } else {
        eprintln!(
            "NOTE: skipping the registry-edge check: migration 258, which meets a frame, \
             context, perspective or community endpoint with its own row, has not been \
             applied. Until it is, this check is UNCHECKED, not passing."
        );
        RegistryEdgeTotals::default()
    };
    if registry_stale > 0 {
        failures += 1;
        eprintln!(
            "FAIL: {registry_stale} edge(s) with a non-public frame, context, perspective or \
             community endpoint are not on their endpoints' meet (migration 258), so a reader \
             outside the registry row's group can read an edge naming it. Remediation: \
             `epigraph-tenancy-backfill run --legacy-owner <decision> --entity registry-edges \
             --dry-run`, then the same without `--dry-run`."
        );
    }
    if registry_held > 0 {
        failures += 1;
        eprintln!(
            "FAIL: {registry_held} edge(s) with a non-public frame, context, perspective or \
             community endpoint need three groups (their meet plus the groups their current \
             tuple requires), more than an edge can carry; `--entity registry-edges` holds \
             them. An operator decides each one (delete it, or re-declare an endpoint)."
        );
    }
    if registry_dangling > 0 {
        failures += 1;
        eprintln!(
            "FAIL: {registry_dangling} edge(s) with a non-public frame, context, perspective \
             or community endpoint are off their endpoints' meet and name an endpoint that no \
             longer exists, so no UPDATE can re-meet them (`edges_validate_refs` refuses the \
             write) and `--entity registry-edges` skips them. Remediation: an operator deletes \
             each dangling edge (or restores its missing endpoint), then re-runs `verify`."
        );
    }

    for t in TIER_A {
        if INSTANCE_WIDE_REGISTRIES.contains(t) || matches!(*t, "edges" | "claims" | "evidence") {
            continue;
        }
        if let Some(version) = late_table_absent(pool, t).await? {
            eprintln!(
                "NOTE: skipping the residual check for {t}: migration {version}, which creates \
                 it, has not been applied. Re-run verify after {version} applies; until then \
                 {t} is UNCHECKED, not passing."
            );
            continue;
        }
        let n = residual_for(pool, t, mode).await?;
        if n > 0 {
            failures += 1;
            eprintln!("FAIL: {n} row(s) in {t} still owned by the world group.");
            if !platform {
                print_offenders(pool, t).await?;
            }
        }
    }

    // REPORTED, never a failure: rows owned by an author's OWN personal group
    // while that author has an operator link (any state). They are declared,
    // so the tenancy gate is satisfied; operator binding wants them in the
    // operator's group, and `epigraph-operator reown-linked` moves them.
    // `perspectives` is not listed: its owner is not this binary's concern (the
    // module doc, "`perspectives` and `communities` are instance-wide
    // registries").
    for (table, agent_col) in [("claims", "agent_id"), ("recall_events", "agent_id")] {
        let n = linked_author_personal_residue(pool, table, agent_col).await?;
        if n > 0 {
            eprintln!(
                "REPORT: {n} row(s) in {table} are owned by their author's own personal group \
                 although the author is linked to an operator; `epigraph-operator reown-linked` \
                 moves the claims (not a failure)."
            );
        }
    }

    // Reported, never trusted (062's demotion).
    let incomplete: Vec<String> = sqlx::query_scalar(
        "SELECT entity FROM tenancy_backfill_progress WHERE NOT complete ORDER BY entity",
    )
    .fetch_all(pool)
    .await?;
    if !incomplete.is_empty() {
        eprintln!(
            "note: tenancy_backfill_progress reports these entities incomplete: {}",
            incomplete.join(", ")
        );
    }

    Ok(failures)
}

/// Rows of `table` owned by their author's own personal group (the canonical
/// did_key, created by the author) while that author has an `operator_links`
/// row of any state. `table` and `agent_col` are constants from this file.
async fn linked_author_personal_residue(
    pool: &PgPool,
    table: &str,
    agent_col: &str,
) -> anyhow::Result<i64> {
    Ok(sqlx::query_scalar(&format!(
        "SELECT count(*) FROM {table} t
           JOIN operator_links l ON l.agent_id = t.{agent_col}
           JOIN groups g ON g.id = t.owner_group_id
          WHERE g.kind = 'personal'
            AND g.created_by_agent_id = t.{agent_col}
            AND g.did_key = 'did:epigraph:personal:' || t.{agent_col}::text"
    ))
    .fetch_one(pool)
    .await?)
}

/// Print up to 20 offending ids. Tables without an `id` column
/// (`claim_frames`, `claim_cluster_membership`, `claim_neighborhood_membership`,
/// `claim_embeddings`) are keyed on `claim_id` instead — a per-entity fact, not
/// the uniform PK the acceptance line implies. Several rows of such a table can
/// name one claim (a vector per space), so each key is printed once.
async fn print_offenders(pool: &PgPool, table: &str) -> anyhow::Result<()> {
    let key = match table {
        "claim_frames"
        | "claim_cluster_membership"
        | "claim_neighborhood_membership"
        | "claim_embeddings" => "claim_id",
        _ => "id",
    };
    let ids: Vec<Uuid> = sqlx::query_scalar(&format!(
        "SELECT DISTINCT {key} FROM {table} WHERE owner_group_id = $1 ORDER BY {key} LIMIT 20"
    ))
    .bind(WORLD)
    .fetch_all(pool)
    .await?;
    for id in ids {
        eprintln!("    {table}.{key} = {id}");
    }
    Ok(())
}

/// The ownership pre-flight's register against the migrations it describes
/// (staging review R7).
///
/// [`verify_definer_ownership`] only checks the functions named in
/// [`DEFINER_FUNCTIONS`] and [`DEFERRED_DEFINER_FUNCTIONS`]. A migration that
/// re-owns a new `SECURITY DEFINER` body to `epigraph_maintenance` inside a
/// guarded `DO` block, and is never added to the register, can silently no-op
/// its `OWNER TO` (see [`verify_definer_ownership`]) with nothing reporting it.
/// Two layers. The static tests read `migrations/*.sql` (no database) and
/// attribute each re-own to the migration that makes it; the catalog test
/// (`register_matches_the_maintenance_owned_catalog`) migrates a fresh database
/// to head and diffs the functions `epigraph_maintenance` actually owns against
/// the register, so a re-own spelled in a way the static scan cannot parse (a
/// name list DECLAREd in another statement, a public definer not named
/// `epigraph_*`, an `ALTER FUNCTION .. SECURITY DEFINER` without a CREATE) still
/// fails. Together they fail when:
///
/// * a function some migration re-owns to `epigraph_maintenance` is in neither
///   the register nor one of the named exemption lists below;
/// * a register entry is re-owned by no migration (a typo or a dead entry), or
///   a deferred entry names a migration that does not re-own it;
/// * an exemption is stale, overlaps the register, or no longer holds its
///   reason (an "invoker" is now `SECURITY DEFINER`; a "dropped" body is not
///   dropped).
///
/// The static scan matches on a NORMALISED text (comments stripped, lowercased,
/// whitespace collapsed), so `owner to`, `OWNER  TO` and a line-broken
/// `OWNER\n TO` are one spelling, and it accepts a function named `public.<f>(`
/// or an unqualified `epigraph_<f>(` (resolved on `search_path` public).
#[cfg(test)]
mod definer_register_tests {
    use super::{
        DEDICATED_OWNER_DEFINERS, DEFERRED_DEFINER_FUNCTIONS, DEFINER_FUNCTIONS,
        OPERATOR_FUNCTION_GRANTS,
    };
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;

    /// Re-owned to `epigraph_maintenance`, but `SECURITY INVOKER`: the body runs
    /// with the CALLER's privileges (its `current_user` is the caller, or the
    /// owner of the definer frame that calls it), so its owner changes no answer
    /// and an ownership check would test nothing. The re-own only decides who
    /// may `ALTER` / `CREATE OR REPLACE` it. The static check
    /// `invoker_exemptions_are_still_security_invoker` holds each entry to this
    /// reason: a later redefinition as `SECURITY DEFINER` fails it, and the
    /// function must then be registered with its stake.
    ///
    /// (`epigraph_edge_writer_scope`, 120, `epigraph_edge_source_owned`, 413,
    /// and `epigraph_edge_claim_source_owner`, 482, are also invoker bodies but
    /// ARE registered, for the EXECUTE-grant reason their register entries
    /// give.)
    const INVOKER_EXEMPT: &[&str] = &[
        // 114: the privileged-session predicate, read as the caller (or the
        // maintenance owner of a calling definer), which is its purpose.
        "epigraph_session_is_privileged_writer",
        // 114: the writer-owned attach trigger and the writer-owner guard.
        "epigraph_attach_writer_owner",
        // 479: the frame assignment's lock trigger. It calls the attach lock as
        // the writing session and returns the row unchanged.
        "epigraph_claim_frame_attach_lock",
        "epigraph_writer_owner_guard",
        // 115: the owner-immutability guard.
        "epigraph_owner_immutable_guard",
        // 161: `epigraph_link_operator`'s body, shared with the identity
        // registration. It runs as whichever maintenance-owned definer calls it
        // (or as a maintenance session); EXECUTE is the maintenance role's alone.
        "epigraph_link_operator_body",
        // 164: the team-group verbs' audit `actor`, read from the caller's
        // own transaction-local setting; EXECUTE is the maintenance role's
        // alone.
        "epigraph_team_group_actor",
        // 170 (ruling R-13): the challenge resolution-column guard, read as
        // the caller (or the maintenance owner of 168's resolution definer,
        // which is what lets that definer through).
        "epigraph_challenge_resolution_guard",
        // 207: the intake settings' audit trigger. It runs as the session
        // writing the settings row, which only a maintenance session can.
        "epigraph_bug_report_intake_settings_audit",
        // 284: the declared-edge re-meet rule. IMMUTABLE SQL over its
        // arguments, reads no table; called by the maintenance-owned tenancy
        // trigger, propagation, publicize and share definers. EXECUTE is the
        // maintenance role's alone.
        "epigraph_edge_declared_meet",
        // 450: the declaration capture. It reads the row being inserted and
        // nothing else; its owner changes no answer.
        "epigraph_edges_capture_declaration",
        // 319: the role projection edge guard. It MUST run as the caller: it
        // admits a write when the session is a maintenance member or the
        // current frame is a maintenance-owned definer, which a definer body
        // would always be. Its owner is not what it reads.
        "epigraph_role_projection_edges_guard",
        // 322 (operator ruling C7): the placeholder name an unnamed human is
        // shown under. It reads only `oauth_clients` (no row policy; the
        // application and maintenance roles both SELECT it), as its caller;
        // its owner changes no answer.
        "epigraph_unnamed_agent_name",
        // 335 (human-identity visibility, operator ruling C6): the LEAKPROOF
        // accessor of an ingest record's ingester, `properties ->> 'ingested_by'`.
        // It reads no table at all; its owner changes no answer.
        "epigraph_ingest_record_ingester",
        // 351 (backlog cc71759f): the LEAKPROOF case fold of a document key,
        // `pg_catalog.lower(p_key)`, that `papers_doi_fold_idx` indexes. It
        // reads no table at all; its owner changes no answer.
        "epigraph_document_key_fold",
        // 480: the LEAKPROOF accessor of an embedding job's claim id that
        // `jobs_pending_claim_embedding_idx` indexes. It reads no table at
        // all; its owner changes no answer.
        "epigraph_embedding_job_claim_id",
        // 392 (backlog bc68d4f8): the operator-team column guard on `claims`
        // and the BBA source guard on `mass_functions`, AFTER UPDATE triggers
        // that must see the role the statement runs as (370's row-door
        // shape); EXECUTE is revoked from PUBLIC and the application role.
        "epigraph_operator_team_claim_guard",
        "epigraph_operator_team_bba_guard",
        // 455: what may not go along with a share or publicize, and who would
        // lose the claim to a share. Both run as the maintenance owner of the
        // act that calls them (share and publicize, both registered above);
        // no other role holds EXECUTE.
        "epigraph_visibility_act_block",
        "epigraph_share_readers_losing",
        // 476: the steps of the author widening, the author merge and its
        // revert. Each runs as the maintenance owner of the act that calls it
        // (`epigraph_widen_act_authors`, `epigraph_merge_authors` and
        // `epigraph_revert_agent_merge`, all registered above); no other role
        // holds EXECUTE.
        "epigraph_author_widening_candidates",
        "epigraph_author_edge_read",
        "epigraph_author_credit_names",
        "epigraph_author_narrower_reference",
        "epigraph_author_name_key",
        "epigraph_author_name_matches",
        "epigraph_author_recorded_orcids",
        "epigraph_author_orcid_nodes",
        "epigraph_author_hold",
        "epigraph_author_is_replaced",
        "epigraph_agent_absorbed",
        "epigraph_agents_kept_distinct",
        "epigraph_author_edges_was",
        "epigraph_author_edge_opens",
        "epigraph_author_edge_ends_exist",
        "epigraph_author_edges_settle",
        "epigraph_author_declared_without_room",
        "epigraph_author_set_scope",
        "epigraph_author_move_edges",
        "epigraph_merge_author_node",
        "epigraph_author_follow_merge",
        "epigraph_author_record_replay",
        // 516: the steps of the narrowing that take the author records an act
        // opened back, and the trigger that keeps where such a record came from.
        // Each runs as the maintenance owner of `epigraph_narrow_claims` or
        // `epigraph_widen_act_authors`, both registered above; no other role holds
        // EXECUTE.
        "epigraph_agent_scope_left",
        "epigraph_author_take_back_candidates",
        "epigraph_author_opened_affiliations",
        "epigraph_affiliation_still_credited",
        "epigraph_narrow_act_authors_lock",
        "epigraph_narrow_act_authors",
        // 516: the setting a rehearsal of that narrowing runs under, and the
        // trigger that refuses to commit one. Neither reads a row.
        "epigraph_narrowing_rehearsed",
        "epigraph_narrowing_rehearsal_ends",
        // 503: the reason codes of the author merge and its undo, read by the
        // two definers, as `epigraph_maintenance`.
        "epigraph_author_merge_reasons",
        // 524: the claims a workflow's plan names. The application role calls it
        // too, and must see only what it reads; the two workflow acts that also
        // call it (registered above) are the definers.
        "epigraph_workflow_plan_claims",
        // 517: the same for a paper merge, read by 406's revert definer.
        "epigraph_paper_merge_reasons",
        // 544: the lock on a link's ends, taken inside `epigraph_edges_tenancy`
        // (registered above), and the trigger that asks whether the session that
        // makes a private link public is a privileged one, which is its purpose.
        "epigraph_lock_edge_ends",
        "epigraph_edges_no_widening",
        // 545: the locks of the acts that change who reads a claim. Called by
        // those definers and by a maintenance session; no other role holds EXECUTE.
        "epigraph_lock_claims_for_audience_change",
        "epigraph_lock_claims_for_narrowing",
        // 570: the steps of the narrowing that take a document an act opened back
        // with its claims. Each runs as the maintenance owner of
        // `epigraph_narrow_claims`, registered above; no other role holds EXECUTE.
        "epigraph_paper_take_back_candidates",
        "epigraph_lock_documents_for_narrowing",
        "epigraph_narrow_act_papers",
        // 538: the rule of the `events` read policies. It runs as the session
        // that reads; what each uuid names it asks the tenancy lookups by ids,
        // which are registered above.
        "epigraph_event_subjects_readable",
        "epigraph_event_edge_exists",
        // 547: numbers the audit event of a publish, share or take back, as the
        // session that writes the event (the act's definer body). It reads nothing.
        "epigraph_visibility_act_order",
    ];

    /// Re-owned by a migration, then dropped by a later one: nothing to check.
    const DROPPED: &[(&str, i64)] = &[
        // 071's shim; 084 drops it with the table it wrote through.
        ("epigraph_ownership_transcribe", 84),
        // 089's fragment stamp and 173's audit-report stamp and follow; 354
        // drops them with the harvester tables they wrote.
        ("epigraph_inherit_fragment_tenancy_stmt", 354),
        ("epigraph_audit_report_inherit_tenancy", 354),
        ("epigraph_fragment_audit_reports_follow", 354),
        // 197's and 210's Atlas-named epoch bumps; 452 replaces them with the
        // `epigraph_readable_set_*` functions.
        ("epigraph_atlas_layout_narrowed", 452),
        ("epigraph_atlas_map_bump", 452),
        ("epigraph_atlas_map_stale", 452),
        ("epigraph_atlas_map_stale_row", 452),
    ];

    struct Migration {
        version: i64,
        file: String,
        /// The file with every `--` line comment and `/* .. */` block comment
        /// removed, lowercased, and every whitespace run collapsed to one space.
        /// Every needle matched against it is lowercase.
        sql: String,
    }

    /// Strip comments, lowercase, collapse whitespace. Unquoted SQL identifiers
    /// and keywords are case-insensitive, so this loses nothing the scan needs.
    fn normalise(raw: &str) -> String {
        let no_line_comments = raw
            .lines()
            .map(|l| l.find("--").map_or(l, |i| &l[..i]))
            .collect::<Vec<_>>()
            .join("\n");
        let mut no_comments = String::with_capacity(no_line_comments.len());
        let mut rest = no_line_comments.as_str();
        while let Some(i) = rest.find("/*") {
            no_comments.push_str(&rest[..i]);
            no_comments.push(' ');
            rest = rest[i..].find("*/").map_or("", |j| &rest[i + j + 2..]);
        }
        no_comments.push_str(rest);
        no_comments
            .to_lowercase()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn migrations() -> Vec<Migration> {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../migrations");
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&dir).expect("read migrations/") {
            let path = entry.expect("dir entry").path();
            if path.extension().and_then(|e| e.to_str()) != Some("sql") {
                continue;
            }
            let file = path
                .file_name()
                .expect("file name")
                .to_string_lossy()
                .into_owned();
            let digits: String = file.chars().take_while(char::is_ascii_digit).collect();
            let Ok(version) = digits.parse::<i64>() else {
                continue;
            };
            let raw = std::fs::read_to_string(&path).expect("read migration");
            let sql = normalise(&raw);
            out.push(Migration { version, file, sql });
        }
        out.sort_by_key(|m| m.version);
        assert!(
            out.len() > 100,
            "found only {} migrations under {}; the scan is not looking at the migration set",
            out.len(),
            dir.display()
        );
        out
    }

    fn is_ident(c: char) -> bool {
        c.is_ascii_alphanumeric() || c == '_'
    }

    /// Every function-shaped reference in normalised `text`: `(byte offset,
    /// name)` for each `public.<name>(` (any name) and each unqualified
    /// `epigraph_<name>(`. A name qualified by any other schema
    /// (`pg_catalog.format(`) and an unqualified non-`epigraph_` call
    /// (`format(`, `to_regprocedure(`) are not function names of ours.
    fn function_refs(text: &str) -> Vec<(usize, String)> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < text.len() {
            let c = text[i..].chars().next().expect("char at a char boundary");
            let starts_ident = is_ident(c)
                && !text[..i]
                    .chars()
                    .next_back()
                    .is_some_and(|p| is_ident(p) || p == '.');
            if !starts_ident {
                i += c.len_utf8();
                continue;
            }
            let first: String = text[i..].chars().take_while(|c| is_ident(*c)).collect();
            let mut end = i + first.len();
            let (qualifier, name) = if text[end..].starts_with('.') {
                let second: String = text[end + 1..]
                    .chars()
                    .take_while(|c| is_ident(*c))
                    .collect();
                end += 1 + second.len();
                (Some(first), second)
            } else {
                (None, first)
            };
            let ours = match qualifier.as_deref() {
                Some("public") => !name.is_empty(),
                Some(_) => false,
                None => name.starts_with("epigraph_"),
            };
            if ours && text[end..].trim_start().starts_with('(') {
                out.push((i, name));
            }
            i = end.max(i + 1);
        }
        out
    }

    /// The names of [`function_refs`].
    fn public_function_names(text: &str) -> Vec<String> {
        function_refs(text).into_iter().map(|(_, n)| n).collect()
    }

    /// `function name -> versions of the migrations that re-own it to
    /// epigraph_maintenance`.
    ///
    /// A statement is the text between two `;`. Both forms the migrations use
    /// keep the function names inside the statement that carries
    /// `OWNER TO epigraph_maintenance`: the literal form
    /// (`EXECUTE 'ALTER FUNCTION public.f(..) ' 'OWNER TO epigraph_maintenance'`,
    /// the name possibly split across concatenated literals) and the loop form
    /// (`FOREACH f IN ARRAY ARRAY['public.f(..)', ..] LOOP EXECUTE
    /// format('ALTER FUNCTION %s OWNER TO epigraph_maintenance', f)`). A
    /// `GRANT ... TO epigraph_maintenance` does not match, and prose mentioning
    /// `OWNER TO` is in the comments [`migrations`] strips.
    ///
    /// A re-own statement that yields NO function name fails the scan: its
    /// names live somewhere this parser does not look (a list DECLAREd in an
    /// earlier statement, a name built by string concatenation), so the scan
    /// would otherwise under-count silently.
    fn reowned(migs: &[Migration]) -> BTreeMap<String, BTreeSet<i64>> {
        let mut out: BTreeMap<String, BTreeSet<i64>> = BTreeMap::new();
        let mut nameless = Vec::new();
        for m in migs {
            for stmt in m.sql.split(';') {
                if !stmt.contains("owner to epigraph_maintenance") {
                    continue;
                }
                let names = public_function_names(stmt);
                if names.is_empty() {
                    nameless.push(format!("{}: {}", m.file, stmt.trim()));
                }
                for name in names {
                    out.entry(name).or_default().insert(m.version);
                }
            }
        }
        assert!(
            nameless.is_empty(),
            "these statements re-own something to epigraph_maintenance but name no \
             function the scan can read (e.g. the names are DECLAREd in another statement); \
             inline the ARRAY[...] into the FOREACH, or name the function in the statement: \
             {nameless:#?}"
        );
        // Calibration, so the scan cannot pass vacuously: names from the loop
        // form, the literal form, and literals split mid-signature.
        for (name, version) in [
            ("epigraph_edges_tenancy", 70),
            ("epigraph_agent_key_set_status", 118),
            ("epigraph_claim_tenancy_by_ids", 86),
            ("epigraph_record_cascade_deferral", 117),
            ("epigraph_admin_patch_claim", 111),
        ] {
            assert!(
                out.get(name).is_some_and(|v| v.contains(&version)),
                "calibration: the scan did not find migration {version}'s re-own of \
                 public.{name}; the parser is broken, not the register"
            );
        }
        out
    }

    fn register() -> BTreeSet<&'static str> {
        DEFINER_FUNCTIONS
            .iter()
            .copied()
            .chain(DEFERRED_DEFINER_FUNCTIONS.iter().map(|(n, _)| *n))
            .collect()
    }

    /// The LAST statement, across the migrations in order, that decides whether
    /// `public.<name>` is `SECURITY DEFINER`: `(file, text)`, where the text is
    /// either a `CREATE [OR REPLACE] FUNCTION` header (up to the body's ` as `)
    /// or an `ALTER FUNCTION <name>(..) .. SECURITY {DEFINER|INVOKER}` (up to
    /// its `;`). An `ALTER FUNCTION` that sets neither (an `OWNER TO`, a
    /// `SET search_path`) decides nothing and is skipped.
    fn latest_security_decider(migs: &[Migration], name: &str) -> Option<(String, String)> {
        let mut found = None;
        for m in migs {
            for (i, n) in function_refs(&m.sql) {
                if n != name {
                    continue;
                }
                let before = m.sql[..i].trim_end();
                let tail = &m.sql[i..];
                if before.ends_with("create or replace function")
                    || before.ends_with("create function")
                {
                    let end = tail.find(" as ").unwrap_or(tail.len());
                    found = Some((m.file.clone(), tail[..end].to_string()));
                } else if before.ends_with("alter function") {
                    let end = tail.find(';').unwrap_or(tail.len());
                    let stmt = &tail[..end];
                    if stmt.contains("security definer") || stmt.contains("security invoker") {
                        found = Some((m.file.clone(), stmt.to_string()));
                    }
                }
            }
        }
        found
    }

    #[test]
    fn every_maintenance_reowned_function_is_registered_or_exempt() {
        let migs = migrations();
        let reowned = reowned(&migs);
        let register = register();
        let exempt: BTreeSet<&str> = INVOKER_EXEMPT
            .iter()
            .copied()
            .chain(DROPPED.iter().map(|(n, _)| *n))
            .collect();
        let missing: Vec<String> = reowned
            .iter()
            .filter(|(n, _)| !register.contains(n.as_str()) && !exempt.contains(n.as_str()))
            .map(|(n, v)| format!("public.{n} (re-owned by migration(s) {v:?})"))
            .collect();
        assert!(
            missing.is_empty(),
            "these functions are re-owned to epigraph_maintenance but the ownership \
             pre-flight does not check them: {missing:?}. Add each SECURITY DEFINER body to \
             DEFERRED_DEFINER_FUNCTIONS with a note on what a non-member owner breaks (fail \
             closed or open), or, for a SECURITY INVOKER body, to INVOKER_EXEMPT"
        );
    }

    #[test]
    fn every_register_entry_is_reowned_by_its_migration() {
        let migs = migrations();
        let reowned = reowned(&migs);
        for name in DEFINER_FUNCTIONS {
            assert!(
                reowned.contains_key(*name),
                "DEFINER_FUNCTIONS names public.{name}, which no migration re-owns to \
                 epigraph_maintenance (a typo or a dead entry)"
            );
        }
        for (name, version) in DEFERRED_DEFINER_FUNCTIONS {
            let versions = reowned.get(*name).unwrap_or_else(|| {
                panic!(
                    "DEFERRED_DEFINER_FUNCTIONS names public.{name}, which no migration \
                     re-owns to epigraph_maintenance (a typo or a dead entry)"
                )
            });
            assert!(
                versions.contains(version),
                "DEFERRED_DEFINER_FUNCTIONS says migration {version} installs public.{name}, \
                 but only {versions:?} re-own it; the skip NOTE would name the wrong migration"
            );
        }
    }

    #[test]
    fn exemptions_are_disjoint_from_the_register_and_not_stale() {
        let migs = migrations();
        let reowned = reowned(&migs);
        let register = register();
        let lists: [(&str, Vec<&str>); 2] = [
            ("INVOKER_EXEMPT", INVOKER_EXEMPT.to_vec()),
            ("DROPPED", DROPPED.iter().map(|(n, _)| *n).collect()),
        ];
        let mut seen = BTreeSet::new();
        for (list, names) in &lists {
            for name in names {
                assert!(
                    reowned.contains_key(*name),
                    "{list} names public.{name}, which no migration re-owns; drop the entry"
                );
                assert!(
                    !register.contains(name),
                    "public.{name} is both registered and in {list}; keep one"
                );
                assert!(
                    seen.insert(*name),
                    "public.{name} is in two exemption lists"
                );
            }
        }
    }

    #[test]
    fn invoker_exemptions_are_still_security_invoker() {
        let migs = migrations();
        for name in INVOKER_EXEMPT {
            let (file, header) = latest_security_decider(&migs, name)
                .unwrap_or_else(|| panic!("no migration creates public.{name}"));
            assert!(
                header.contains("security invoker") && !header.contains("security definer"),
                "public.{name} is exempt as a SECURITY INVOKER body, but its latest definition \
                 or ALTER ({file}: {header:?}) does not declare SECURITY INVOKER; if it is now a \
                 definer, register it in DEFERRED_DEFINER_FUNCTIONS with its stake and drop it \
                 from INVOKER_EXEMPT"
            );
        }
    }

    /// The catalog is the ground truth the static scan approximates. Migrate a
    /// fresh database to head and require the set of function names
    /// `epigraph_maintenance` owns to EQUAL the register plus the exemptions
    /// (an equality, not a subset, in both directions):
    ///
    /// * an owned function in no list is a re-own nobody registered, however
    ///   the migration spelled it (unqualified, lowercase, a DECLAREd name
    ///   list, a name not starting `epigraph_`);
    /// * a listed function that is NOT maintenance-owned means an `OWNER TO`
    ///   silently no-opped at migrate time (the migrator was not a member of
    ///   the role, so the guarded `DO` block skipped it), which also stops this
    ///   test from passing vacuously on a cluster where no re-own applied;
    /// * an `INVOKER_EXEMPT` body the catalog shows as `SECURITY DEFINER` (e.g.
    ///   flipped by `ALTER FUNCTION .. SECURITY DEFINER`) has lost its reason.
    ///
    /// `DROPPED` names are expected to be absent. Needs `DATABASE_URL` (a
    /// superuser, or a role that is a member of `epigraph_maintenance`, as CI's
    /// service container is).
    #[sqlx::test(migrations = "../../migrations")]
    async fn register_matches_the_maintenance_owned_catalog(pool: sqlx::PgPool) {
        let rows: Vec<(String, String, bool)> = sqlx::query_as(
            "SELECT n.nspname::text, p.proname::text, p.prosecdef \
               FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace \
              WHERE pg_get_userbyid(p.proowner) = 'epigraph_maintenance'",
        )
        .fetch_all(&pool)
        .await
        .expect("list the functions epigraph_maintenance owns");

        let outside_public: Vec<String> = rows
            .iter()
            .filter(|(schema, _, _)| schema != "public")
            .map(|(schema, name, _)| format!("{schema}.{name}"))
            .collect();
        assert!(
            outside_public.is_empty(),
            "epigraph_maintenance owns functions outside public, which verify's pre-flight \
             (public.<name> only) cannot check: {outside_public:?}"
        );

        let owned: BTreeSet<&str> = rows.iter().map(|(_, n, _)| n.as_str()).collect();
        let dedicated: BTreeSet<&str> = DEDICATED_OWNER_DEFINERS
            .iter()
            .map(|(n, _, _)| *n)
            .collect();
        // 251: registered, but owned by the ledger's NOLOGIN owner at head.
        let ledger_owned: BTreeSet<&str> = super::LEDGER_OWNED_DEFINERS.iter().copied().collect();
        let listed: BTreeSet<&str> = register()
            .into_iter()
            .chain(INVOKER_EXEMPT.iter().copied())
            .filter(|n| !dedicated.contains(n))
            .filter(|n| !ledger_owned.contains(n))
            .collect();
        // A dedicated-owner definer is owned by EXACTLY its role at head (a
        // silently no-opped re-own leaves it with epigraph_maintenance, which
        // the `owned` equality below would then report as unlisted).
        for (name, role, version) in DEDICATED_OWNER_DEFINERS {
            assert!(
                register().contains(name),
                "DEDICATED_OWNER_DEFINERS names public.{name}, which is not registered"
            );
            let owners: Vec<String> = sqlx::query_scalar(
                "SELECT pg_get_userbyid(p.proowner)::text FROM pg_proc p \
                   JOIN pg_namespace n ON n.oid = p.pronamespace \
                  WHERE n.nspname = 'public' AND p.proname = $1",
            )
            .bind(name)
            .fetch_all(&pool)
            .await
            .expect("owner of a dedicated-owner definer");
            assert!(
                !owners.is_empty() && owners.iter().all(|o| o == role),
                "public.{name} must be owned by {role} at head (migration {version}); found \
                 {owners:?}"
            );
        }
        for name in &ledger_owned {
            assert!(
                register().contains(name),
                "LEDGER_OWNED_DEFINERS names public.{name}, which is not registered"
            );
            let owner: String = sqlx::query_scalar(
                "SELECT pg_get_userbyid(p.proowner)::text FROM pg_proc p \
                   JOIN pg_namespace n ON n.oid = p.pronamespace \
                  WHERE n.nspname = 'public' AND p.proname = $1",
            )
            .bind(name)
            .fetch_one(&pool)
            .await
            .unwrap_or_else(|e| panic!("public.{name}: {e}"));
            assert_eq!(
                owner,
                super::LEDGER_OWNER_ROLE,
                "public.{name} is listed as the ledger owner's at head"
            );
        }
        let unlisted: Vec<&&str> = owned.difference(&listed).collect();
        assert!(
            unlisted.is_empty(),
            "epigraph_maintenance owns these public functions at head, but neither the \
             register nor an exemption names them, so verify's ownership pre-flight never \
             checks them: {unlisted:?}. Register each SECURITY DEFINER body in \
             DEFERRED_DEFINER_FUNCTIONS with a note on what a non-member owner breaks, or put a \
             SECURITY INVOKER body in INVOKER_EXEMPT"
        );
        let not_owned: Vec<&&str> = listed.difference(&owned).collect();
        assert!(
            not_owned.is_empty(),
            "these functions are listed but epigraph_maintenance does not own them at head: \
             {not_owned:?}. Either the entry is dead, or a guarded OWNER TO silently no-opped \
             because the migrating role is not a member of epigraph_maintenance (run this test \
             as a superuser or a member)"
        );
        for (name, _) in DROPPED {
            assert!(
                !owned.contains(name),
                "DROPPED says public.{name} is gone, but epigraph_maintenance owns it at head"
            );
        }

        let definer_exempt: Vec<&str> = rows
            .iter()
            .filter(|(_, n, secdef)| *secdef && INVOKER_EXEMPT.contains(&n.as_str()))
            .map(|(_, n, _)| n.as_str())
            .collect();
        assert!(
            definer_exempt.is_empty(),
            "exempt as SECURITY INVOKER, but SECURITY DEFINER in the catalog at head: \
             {definer_exempt:?}; register each in DEFERRED_DEFINER_FUNCTIONS with its stake and \
             drop it from INVOKER_EXEMPT"
        );
    }

    #[test]
    fn dropped_exemptions_are_dropped() {
        let migs = migrations();
        for (name, version) in DROPPED {
            let m = migs
                .iter()
                .find(|m| m.version == *version)
                .unwrap_or_else(|| panic!("no migration {version}"));
            assert!(
                m.sql
                    .contains(&format!("drop function if exists public.{name}("))
                    || m.sql.contains(&format!("drop function public.{name}(")),
                "DROPPED says migration {version} drops public.{name}, but {} does not",
                m.file
            );
            let recreated: Vec<&str> = migs
                .iter()
                .filter(|later| later.version > *version)
                .filter(|later| {
                    function_refs(&later.sql)
                        .iter()
                        .any(|(_, n)| n.as_str() == *name)
                })
                .map(|later| later.file.as_str())
                .collect();
            assert!(
                recreated.is_empty(),
                "public.{name} is exempt as dropped by {version}, but {recreated:?} name it again"
            );
        }
    }

    /// Migration 257 (backlog 9cec11f7): `verify` reports a retire verb that
    /// 257 could not re-own to its dedicated role (the NOTICE path: the verb
    /// keeps working as `epigraph_maintenance`, and the direct-retire control
    /// is silently off). CONTROL: at head it passes.
    ///
    /// Verified to fail: the check's owner comparison removed -> 0 failures
    /// after the re-own back.
    #[sqlx::test(migrations = "../../migrations")]
    async fn verify_reports_a_retire_verb_257_could_not_reown(pool: sqlx::PgPool) {
        assert_eq!(
            super::verify_dedicated_definer_owners(&pool)
                .await
                .expect("check at head"),
            0,
            "a database migrated to head passes"
        );
        sqlx::query(
            "ALTER FUNCTION public.epigraph_retire_operator_link(uuid, text, boolean) \
             OWNER TO epigraph_maintenance",
        )
        .execute(&pool)
        .await
        .expect("re-own the verb back");
        assert_eq!(
            super::verify_dedicated_definer_owners(&pool)
                .await
                .expect("check"),
            1,
            "a verb left with epigraph_maintenance is reported"
        );
    }

    /// Migration 257's role isolation, re-checked by `verify` after the
    /// migration (T69 review): a non-superuser granted the retirer role WITH
    /// ADMIN OPTION only (no INHERIT, no SET: on PostgreSQL 16 it can still
    /// grant the role to itself), and a non-superuser CREATEROLE login, are
    /// each reported. The offending roles live in ONE transaction that is
    /// rolled back: roles are cluster-wide, and a committed one would make
    /// 257 refuse to apply in every database migrating beside this test.
    /// CONTROL: at head, and in the clean transaction, it passes.
    ///
    /// Verified to fail: the check's MEMBER / ADMIN OPTION arms removed (the
    /// old USAGE / SET predicate) -> the ADMIN-only holder is not reported;
    /// the CREATEROLE arm removed -> the CREATEROLE login is not reported.
    #[sqlx::test(migrations = "../../migrations")]
    async fn verify_reports_a_retirer_role_that_is_not_isolated(pool: sqlx::PgPool) {
        let mut conn = pool.acquire().await.expect("acquire");
        assert_eq!(
            super::verify_operator_link_retirer_isolation(&mut conn)
                .await
                .expect("check at head"),
            0,
            "a database migrated to head passes"
        );
        let pg16: bool =
            sqlx::query_scalar("SELECT current_setting('server_version_num')::integer >= 160000")
                .fetch_one(&mut *conn)
                .await
                .expect("server version");
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let admin_only = format!("t69_retirer_admin_{suffix}");
        let creator = format!("t69_retirer_createrole_{suffix}");

        let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
        sqlx::query(&format!("CREATE ROLE {admin_only} NOLOGIN NOINHERIT"))
            .execute(&mut *tx)
            .await
            .expect("create the admin-only role");
        let grant = if pg16 {
            format!(
                "GRANT epigraph_operator_link_retirer TO {admin_only} \
                 WITH ADMIN TRUE, INHERIT FALSE, SET FALSE"
            )
        } else {
            format!("GRANT epigraph_operator_link_retirer TO {admin_only} WITH ADMIN OPTION")
        };
        sqlx::query(&grant)
            .execute(&mut *tx)
            .await
            .expect("grant the retirer role with ADMIN OPTION only");
        let admin_faults = super::verify_operator_link_retirer_isolation(&mut tx)
            .await
            .expect("check with the ADMIN-only grant");
        sqlx::query(&format!(
            "REVOKE epigraph_operator_link_retirer FROM {admin_only}"
        ))
        .execute(&mut *tx)
        .await
        .expect("revoke it again");
        let clean = super::verify_operator_link_retirer_isolation(&mut tx)
            .await
            .expect("check after the revoke");
        sqlx::query(&format!("CREATE ROLE {creator} NOLOGIN CREATEROLE"))
            .execute(&mut *tx)
            .await
            .expect("create a CREATEROLE role");
        let creator_faults = super::verify_operator_link_retirer_isolation(&mut tx)
            .await
            .expect("check with the CREATEROLE role");
        tx.rollback()
            .await
            .expect("rollback: the roles are never committed");

        assert!(
            admin_faults >= 1,
            "an ADMIN-only holder of the retirer role is reported"
        );
        assert_eq!(clean, 0, "CONTROL: with the grant revoked it passes");
        assert_eq!(
            creator_faults, 1,
            "a non-superuser CREATEROLE login is reported"
        );
    }

    /// Migration 410's control, re-checked by `verify`: DELETE on `frames`
    /// granted back to the maintenance role (158's grant re-run by hand), and
    /// a non-superuser granted the owner role, are each reported. Staged in ONE
    /// transaction that is rolled back (roles are cluster-wide, and a committed
    /// member would make 410 refuse in every database migrating beside this
    /// test). CONTROL: at head, and after the rollback, it passes.
    #[sqlx::test(migrations = "../../migrations")]
    async fn verify_reports_a_reopened_frame_delete(pool: sqlx::PgPool) {
        let mut conn = pool.acquire().await.expect("acquire");
        assert_eq!(
            super::verify_frame_purger(&mut conn)
                .await
                .expect("check at head"),
            0,
            "a database migrated to head passes"
        );
        let member = format!("t_frd_member_{}", uuid::Uuid::new_v4().simple());

        let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
        sqlx::query("GRANT DELETE ON public.frames TO epigraph_maintenance")
            .execute(&mut *tx)
            .await
            .expect("re-grant 158");
        let regrant = super::verify_frame_purger(&mut tx)
            .await
            .expect("check with 158's grant back");
        sqlx::query("REVOKE DELETE ON public.frames FROM epigraph_maintenance")
            .execute(&mut *tx)
            .await
            .expect("revoke it again");
        sqlx::query(&format!(
            "CREATE ROLE {member} NOLOGIN IN ROLE epigraph_frame_purger"
        ))
        .execute(&mut *tx)
        .await
        .expect("create a member of the owner role");
        let membered = super::verify_frame_purger(&mut tx)
            .await
            .expect("check with a member");
        tx.rollback().await.expect("rollback: nothing is committed");
        let after = super::verify_frame_purger(&mut conn)
            .await
            .expect("check after the rollback");

        assert_eq!(
            regrant, 1,
            "the maintenance role's DELETE on frames is reported"
        );
        assert_eq!(
            membered, 1,
            "a non-superuser member of the owner role is reported"
        );
        assert_eq!(after, 0, "CONTROL: after the rollback it passes");
    }

    /// The rest of migration 410's control, re-checked by `verify` (review of
    /// backlog e5afc944): the owner role given LOGIN (a superuser's `ALTER
    /// ROLE`; a login as it deletes frames with no custodian and no audit
    /// row), the owner role made a member of a role other than
    /// `epigraph_maintenance`, and the definer dropped while `_sqlx_migrations`
    /// still records 410 (410-undo run with the version row kept, so 158's
    /// bare delete is back) are each reported. Staged in ONE transaction that
    /// is rolled back (roles are cluster-wide). CONTROL: after the rollback it
    /// passes.
    #[sqlx::test(migrations = "../../migrations")]
    async fn verify_reports_a_loginable_or_extra_membered_purger_or_a_dropped_definer(
        pool: sqlx::PgPool,
    ) {
        let mut conn = pool.acquire().await.expect("acquire");
        let group = format!("t_frd_group_{}", uuid::Uuid::new_v4().simple());

        let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
        sqlx::query("ALTER ROLE epigraph_frame_purger LOGIN")
            .execute(&mut *tx)
            .await
            .expect("give the owner role LOGIN");
        let login = super::verify_frame_purger(&mut tx)
            .await
            .expect("check with LOGIN");
        sqlx::query("ALTER ROLE epigraph_frame_purger NOLOGIN")
            .execute(&mut *tx)
            .await
            .expect("take LOGIN back");
        sqlx::query(&format!("CREATE ROLE {group} NOLOGIN"))
            .execute(&mut *tx)
            .await
            .expect("create a group role");
        sqlx::query(&format!("GRANT {group} TO epigraph_frame_purger"))
            .execute(&mut *tx)
            .await
            .expect("make the owner role a member of it");
        let membered = super::verify_frame_purger(&mut tx)
            .await
            .expect("check with the extra membership");
        sqlx::query(&format!("REVOKE {group} FROM epigraph_frame_purger"))
            .execute(&mut *tx)
            .await
            .expect("revoke it");
        sqlx::query(&format!("DROP FUNCTION {}", super::FRAME_PURGER_DEFINER))
            .execute(&mut *tx)
            .await
            .expect("drop the definer (410-undo's first step)");
        let dropped = super::verify_frame_purger(&mut tx)
            .await
            .expect("check with no definer");
        tx.rollback().await.expect("rollback: nothing is committed");
        let after = super::verify_frame_purger(&mut conn)
            .await
            .expect("check after the rollback");

        assert_eq!(login, 1, "a LOGIN owner role is reported");
        assert_eq!(
            membered, 1,
            "an owner-role membership other than epigraph_maintenance is reported"
        );
        assert_eq!(
            dropped, 1,
            "a missing definer with 410 recorded applied is reported, not skipped"
        );
        assert_eq!(after, 0, "CONTROL: after the rollback it passes");
    }

    /// Migrations 161 and 350's attestor isolation, re-checked by `verify`
    /// (backlog cfaa5065): a non-superuser granted the attestor WITH ADMIN
    /// OPTION only (no INHERIT, no SET: on PostgreSQL 16 it can still grant
    /// the role to itself), and a non-superuser CREATEROLE login, are each
    /// reported. Staged in ONE transaction that is rolled back (roles are
    /// cluster-wide). CONTROL: at head, and with the grant revoked, it passes.
    ///
    /// Verified to fail: with 350 replaced by a no-op, and with 350 re-stating
    /// 161's USAGE / SET arm (its migrate-time raise kept), the ADMIN-only
    /// holder gives 0 failures, not 2.
    #[sqlx::test(migrations = "../../migrations")]
    async fn verify_reports_an_attestor_that_is_not_isolated(pool: sqlx::PgPool) {
        let mut conn = pool.acquire().await.expect("acquire");
        assert_eq!(
            super::verify_identity_attestor_isolation(&mut conn)
                .await
                .expect("check at head"),
            0,
            "a database migrated to head passes"
        );
        let pg16: bool =
            sqlx::query_scalar("SELECT current_setting('server_version_num')::integer >= 160000")
                .fetch_one(&mut *conn)
                .await
                .expect("server version");
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let admin_only = format!("t350_attestor_admin_{suffix}");
        let creator = format!("t350_attestor_createrole_{suffix}");

        let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
        sqlx::query(&format!("CREATE ROLE {admin_only} NOLOGIN NOINHERIT"))
            .execute(&mut *tx)
            .await
            .expect("create the admin-only role");
        let grant = if pg16 {
            format!(
                "GRANT epigraph_identity_attestor TO {admin_only} \
                 WITH ADMIN TRUE, INHERIT FALSE, SET FALSE"
            )
        } else {
            format!("GRANT epigraph_identity_attestor TO {admin_only} WITH ADMIN OPTION")
        };
        sqlx::query(&grant)
            .execute(&mut *tx)
            .await
            .expect("grant the attestor with ADMIN OPTION only");
        let admin_faults = super::verify_identity_attestor_isolation(&mut tx)
            .await
            .expect("check with the ADMIN-only grant");
        sqlx::query(&format!(
            "REVOKE epigraph_identity_attestor FROM {admin_only}"
        ))
        .execute(&mut *tx)
        .await
        .expect("revoke it again");
        let clean = super::verify_identity_attestor_isolation(&mut tx)
            .await
            .expect("check after the revoke");
        sqlx::query(&format!("CREATE ROLE {creator} NOLOGIN CREATEROLE"))
            .execute(&mut *tx)
            .await
            .expect("create a CREATEROLE role");
        let creator_faults = super::verify_identity_attestor_isolation(&mut tx)
            .await
            .expect("check with the CREATEROLE role");
        tx.rollback()
            .await
            .expect("rollback: the roles are never committed");

        assert_eq!(
            admin_faults, 2,
            "an ADMIN-only holder of the attestor is reported (as a member and as an ADMIN \
             OPTION holder)"
        );
        assert_eq!(clean, 0, "CONTROL: with the grant revoked it passes");
        assert_eq!(
            creator_faults, 1,
            "a non-superuser CREATEROLE login is reported"
        );
    }

    /// `verify`'s app-grant check runs as a PRE-FLIGHT, before later
    /// migrations apply, so a database below 179 (which has 165's boolean
    /// `epigraph_bind_group_role` / `epigraph_define_group_role` but not 179's
    /// text overloads) must be CHECKED, not aborted: an entry whose SIGNATURE
    /// is not installed is skipped, although a function of that NAME exists.
    /// With 179 recorded as applied, each missing overload is a failure.
    /// CONTROL: at head every entry is checked and passes, and a stray grant
    /// on an overload that IS installed is still reported.
    #[sqlx::test(migrations = "../../migrations")]
    async fn the_grant_check_skips_an_overload_whose_migration_is_not_applied(pool: sqlx::PgPool) {
        assert_eq!(
            super::verify_operator_function_grants(&pool)
                .await
                .expect("check at head"),
            0,
            "a database migrated to head passes"
        );
        for stmt in [
            "DROP FUNCTION public.epigraph_define_group_role(text, text, uuid, text, text, text)",
            "DROP FUNCTION public.epigraph_bind_group_role(text, uuid, text, text, text)",
        ] {
            sqlx::query(stmt).execute(&pool).await.expect(stmt);
        }
        assert_eq!(
            super::verify_operator_function_grants(&pool)
                .await
                .expect("a database that lost 179's overloads"),
            2,
            "179 is recorded as applied, so each missing overload is reported"
        );
        sqlx::query("DELETE FROM _sqlx_migrations WHERE version = 179")
            .execute(&pool)
            .await
            .expect("unrecord 179");
        assert_eq!(
            super::verify_operator_function_grants(&pool)
                .await
                .expect("a database below 179 is checked, not aborted"),
            0,
            "the uninstalled overloads are skipped; every installed entry still passes"
        );
        sqlx::query(
            "GRANT EXECUTE ON FUNCTION \
             public.epigraph_bind_group_role(text, uuid, text, boolean, text) TO epigraph_app",
        )
        .execute(&pool)
        .await
        .expect("stray grant");
        assert_eq!(
            super::verify_operator_function_grants(&pool)
                .await
                .expect("check"),
            1,
            "CONTROL: the installed boolean overload is still checked"
        );
    }

    /// `verify`'s 166 coverage check passes on a database migrated to head,
    /// and fails for a table the application role is handed after the
    /// migration ran (the deployed-database drift a clean-migrate ratchet
    /// cannot see) and for a table whose trigger was dropped. CONTROL:
    /// covering the new table with the trigger passes again.
    #[sqlx::test(migrations = "../../migrations")]
    async fn verify_reports_an_app_writable_table_without_the_role_holder_write_check(
        pool: sqlx::PgPool,
    ) {
        assert_eq!(
            super::verify_role_holder_write_check_coverage(&pool)
                .await
                .expect("check"),
            0,
            "a database migrated to head is covered"
        );
        for stmt in [
            // 077's default privileges hand a new table full DML; take them
            // back so the table carries exactly the grant named here.
            "CREATE TABLE public.rol_probe_after_166 (id integer)",
            "REVOKE ALL ON public.rol_probe_after_166 FROM epigraph_app",
            "GRANT INSERT ON public.rol_probe_after_166 TO epigraph_app",
        ] {
            sqlx::query(stmt).execute(&pool).await.expect(stmt);
        }
        assert_eq!(
            super::verify_role_holder_write_check_coverage(&pool)
                .await
                .expect("check"),
            1,
            "a table granted to the application role after 166 is reported"
        );
        sqlx::query(
            "CREATE TRIGGER role_agent_write_check \
             BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON public.rol_probe_after_166 \
             FOR EACH STATEMENT EXECUTE FUNCTION public.epigraph_role_agent_write_check()",
        )
        .execute(&pool)
        .await
        .expect("cover it");
        assert_eq!(
            super::verify_role_holder_write_check_coverage(&pool)
                .await
                .expect("check"),
            0,
            "CONTROL: covered, it passes"
        );
        sqlx::query("DROP TRIGGER role_agent_write_check ON public.events")
            .execute(&pool)
            .await
            .expect("drop one");
        assert_eq!(
            super::verify_role_holder_write_check_coverage(&pool)
                .await
                .expect("check"),
            1,
            "a table whose trigger was dropped is reported"
        );
    }

    /// `verify`'s app-grant check covers migration 180's two definers: a
    /// stray EXECUTE grant to the application role on the legacy-parent rule
    /// (an existence oracle over the FORCEd `operator_links`) or on the
    /// after-the-fact record is reported. CONTROL: at head both pass.
    #[sqlx::test(migrations = "../../migrations")]
    async fn the_grant_check_reports_an_app_grant_on_a_180_definer(pool: sqlx::PgPool) {
        assert_eq!(
            super::verify_operator_function_grants(&pool)
                .await
                .expect("check at head"),
            0,
            "a database migrated to head passes"
        );
        for (n, signature) in [
            "public.epigraph_is_legacy_fleet_parent(uuid)",
            "public.epigraph_record_legacy_succession(uuid, uuid, text, text)",
        ]
        .into_iter()
        .enumerate()
        {
            sqlx::query(&format!(
                "GRANT EXECUTE ON FUNCTION {signature} TO epigraph_app"
            ))
            .execute(&pool)
            .await
            .expect("stray grant");
            assert_eq!(
                super::verify_operator_function_grants(&pool)
                    .await
                    .expect("check"),
                n + 1,
                "a stray app grant on {signature} is reported"
            );
        }
    }

    /// Without the application role no EXECUTE check can run: one failure, not a
    /// silent pass. CONTROL: at head, with the role, it passes.
    #[sqlx::test(migrations = "../../migrations")]
    async fn the_grant_check_fails_without_the_application_role(pool: sqlx::PgPool) {
        assert_eq!(
            super::verify_function_grants_to(&pool, super::APP_ROLE)
                .await
                .expect("check at head"),
            0
        );
        assert_eq!(
            super::verify_function_grants_to(&pool, "no_such_application_role")
                .await
                .expect("check"),
            1
        );
    }

    /// `verify`'s app-grant check covers the seven definers of 077 and 106 that the
    /// request path calls: each one the application role cannot EXECUTE is
    /// reported. CONTROL: at head all pass.
    #[sqlx::test(migrations = "../../migrations")]
    async fn the_grant_check_covers_the_077_and_106_definers(pool: sqlx::PgPool) {
        assert_eq!(
            super::verify_operator_function_grants(&pool)
                .await
                .expect("check at head"),
            0,
            "a database migrated to head passes"
        );
        for (n, signature) in [
            "public.epigraph_is_group_admin(uuid)",
            "public.epigraph_live_memberships(uuid)",
            "public.epigraph_is_group_creator(uuid)",
            "public.epigraph_ensure_personal_group(uuid)",
            "public.epigraph_provision_oauth_agent(bytea, text, text)",
            "public.epigraph_community_add_member(uuid, uuid, uuid)",
            "public.epigraph_community_remove_member(uuid, uuid, uuid)",
        ]
        .into_iter()
        .enumerate()
        {
            sqlx::query(&format!(
                "REVOKE EXECUTE ON FUNCTION {signature} FROM epigraph_app"
            ))
            .execute(&pool)
            .await
            .expect(signature);
            assert_eq!(
                super::verify_operator_function_grants(&pool)
                    .await
                    .expect("check"),
                n + 1,
                "{signature} is reported"
            );
        }
    }

    /// `verify` reports a ledger the owner no longer alone writes (251,
    /// backlog 6bdac68f): a login granted INSERT on it, and row security
    /// enabled on it, are each a failure. CONTROL: at head it passes. Both
    /// faults are local to this test's database (a GRANT of the owner role
    /// itself would be cluster-wide; `bba_guard_owner.rs` covers those inside
    /// rolled-back transactions).
    #[sqlx::test(migrations = "../../migrations")]
    async fn verify_reports_a_ledger_another_role_can_write(pool: sqlx::PgPool) {
        assert_eq!(
            super::verify_bba_guard_owner(&pool)
                .await
                .expect("check at head"),
            0,
            "a database migrated to head passes"
        );
        let login = format!("t63_ledger_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE ROLE {login} LOGIN NOSUPERUSER"))
            .execute(&pool)
            .await
            .expect("a login");
        sqlx::query(&format!(
            "GRANT INSERT ON public.mass_function_purge_grants TO {login}"
        ))
        .execute(&pool)
        .await
        .expect("a stray grant");
        let one = super::verify_bba_guard_owner(&pool).await.expect("check");
        sqlx::query("ALTER TABLE public.mass_function_purge_grants ENABLE ROW LEVEL SECURITY")
            .execute(&pool)
            .await
            .expect("row security on the ledger");
        let two = super::verify_bba_guard_owner(&pool).await.expect("check");
        sqlx::query(&format!(
            "REVOKE ALL ON public.mass_function_purge_grants FROM {login}"
        ))
        .execute(&pool)
        .await
        .expect("revoke");
        sqlx::query(&format!("DROP ROLE {login}"))
            .execute(&pool)
            .await
            .expect("drop the login");
        assert_eq!(one, 1, "a login that can write the ledger is reported");
        assert_eq!(two, 2, "and row security on it as well");
    }

    // -----------------------------------------------------------------------
    // The EXECUTE register's completeness (backlog a2b079a1)
    // -----------------------------------------------------------------------

    /// From this migration on, every [`DEFERRED_DEFINER_FUNCTIONS`] entry has
    /// an EXECUTE expectation in [`OPERATOR_FUNCTION_GRANTS`] or is a named
    /// exemption below. 161 is where the register was last audited complete;
    /// the earlier deferred definers predate it and are not held to it, except
    /// 118's ([`every_118_definer_has_an_execute_expectation`]).
    const GRANT_REGISTER_COMPLETE_FROM: i64 = 161;

    /// Deferred definers from [`GRANT_REGISTER_COMPLETE_FROM`] on with no
    /// EXECUTE expectation, because each is a TRIGGER function: PostgreSQL
    /// refuses to call one directly ("trigger functions can only be called as
    /// triggers"), and does not check EXECUTE when its trigger fires, so a
    /// grant to the application role on one opens nothing and checking it
    /// would test nothing. `grant_exemptions_are_trigger_functions_and_not_stale`
    /// holds each entry to that reason: a later body that is no longer
    /// `RETURNS trigger` fails it, and the function must then be registered
    /// with its expectation.
    const GRANT_EXEMPT_TRIGGERS: &[&str] = &[
        // 164: the team-group roster guard.
        "epigraph_team_group_roster_verbs_only",
        // 165: the role-binding guards and audit.
        "epigraph_group_role_bindings_guard_insert",
        "epigraph_group_role_bindings_guard_update",
        "epigraph_group_role_bindings_refuse_delete",
        "epigraph_group_role_bindings_audit",
        // 166: the role-agent guards, audit and lineage follow.
        "epigraph_role_agents_guard_insert",
        "epigraph_role_agents_guard_update",
        "epigraph_role_agents_audit",
        "epigraph_role_agents_follow_lineage",
        // 200: the passkey act-confirmer guard and the anchored revoke.
        "epigraph_person_authenticators_guard_act_confirmer",
        "epigraph_person_authenticators_revoke_anchored",
        // 212: the sealed-row vector guards.
        "epigraph_refuse_sealed_claim_vector",
        "epigraph_refuse_sealed_evidence_vector",
        // 217: the factor triggers on edges and claims.
        "auto_create_factor_from_edge",
        "deactivate_superseded_factors",
        // 238: the claims widening guard.
        "epigraph_claims_block_widening",
        // 240: the behavioral-execution tenancy inheritance and its follows.
        "epigraph_behavioral_execution_inherit_tenancy",
        "epigraph_workflow_behavioral_executions_follow",
        "epigraph_claim_behavioral_executions_follow",
        // 250: the masses-written marker and the assessment-event guard.
        "epigraph_mass_function_masses_written",
        "epigraph_events_assessment_guard",
        // 260: the edge declaration recorder.
        "epigraph_edges_record_declaration",
        // 450: the declared-edge guard.
        "epigraph_edges_declared_guard",
        // 285: an anchored passkey's anchor, recorded and kept.
        "epigraph_person_authenticators_anchor",
        // 315: the binding trigger that re-owns a role's projection edges.
        "epigraph_group_role_bindings_reown_role_edges",
        // 356: the declared agent scopes audit.
        "epigraph_agent_scopes_audit",
        // 363: the outcome-report tenancy stamp and its follow.
        "epigraph_workflow_outcome_report_inherit_tenancy",
        "epigraph_workflow_outcome_reports_follow",
        // 368: a workflow row's edges re-met on its re-tenant.
        "epigraph_workflow_edges_follow",
        // 470: an endpoint row's held declared edges, settled on its re-tenant.
        "epigraph_declared_edges_follow",
        // 387: an anchored enrollment's two pending-credential guards.
        "epigraph_passkey_enrollments_guard_insert_pending",
        "epigraph_person_authenticators_guard_insert_pending",
        // 406: a paper row's edges re-met on its re-tenant.
        "epigraph_paper_edges_follow",
        // 475: an author node's edges re-met on its re-tenant.
        "epigraph_agent_edges_follow",
        // 417: the trigger that mints a committed candidate's factors.
        "epigraph_mint_factors_on_candidate_commit",
        // 420: the per-space vector guard and the two deferred checks that a
        // retired or sealed claim keeps no row in claim_embeddings.
        "epigraph_claim_embedding_guard",
        "epigraph_retired_claim_has_no_embeddings",
        "epigraph_sealed_claim_has_no_embeddings",
        // 421: the provenance row's tenancy stamp and its per-kind follow.
        "epigraph_provenance_log_inherit_tenancy",
        "epigraph_provenance_log_follow",
        // 457: the pair a payload row was written under.
        "epigraph_provenance_log_record_written_tenancy",
        // 486: the restatement log's recorder.
        "epigraph_edges_record_public_restatement",
        // 423: the external-identity crosswalk's sync trigger.
        "epigraph_sync_external_identifiers",
        // 426: the experiment and result tenancy stamps and their follows.
        "epigraph_experiment_inherit_tenancy",
        "epigraph_experiment_result_inherit_tenancy",
        "epigraph_claim_experiments_follow",
        "epigraph_experiment_results_follow",
        // 472: the analysis tenancy stamp and its follow.
        "epigraph_analysis_inherit_tenancy",
        "epigraph_claim_analyses_follow",
        // 449: the evidence-vector guard, its seal check, its stamp and follow.
        "epigraph_evidence_embedding_guard",
        "epigraph_sealed_evidence_has_no_embeddings",
        "epigraph_evidence_embedding_inherit_tenancy",
        "epigraph_evidence_embeddings_follow",
        // 431: the reader registry's guards and audit.
        "epigraph_team_authority_readers_guard_insert",
        "epigraph_team_authority_readers_guard_update",
        "epigraph_team_authority_readers_refuse_delete",
        "epigraph_team_authority_readers_audit",
        // 446: the audit of a reopened retired claim.
        "epigraph_claims_reopen_audit",
        // 452: the readable-set epochs' narrowing, statement and row triggers
        // (the bump they call, `epigraph_readable_set_bump`, is a plain
        // function and is registered).
        "epigraph_readable_set_narrowed",
        "epigraph_readable_set_shifted",
        "epigraph_readable_set_shifted_row",
        // 459: the deferred check that a prompt snapshot has its parts.
        "epigraph_agent_prompt_snapshot_has_its_parts",
        // 477: the guards on evidence under a sealed claim.
        "epigraph_evidence_under_seal_guard",
        "epigraph_sealed_claim_owner_guard",
        // 488: the community-membership trigger that clears stale folds.
        "epigraph_community_member_clear_folds",
        // 544: the lock of a change of a row's audience against its links.
        "epigraph_audience_change_waits_for_links",
        // 542: no matcher words about a sealed claim.
        "epigraph_match_candidate_sealed_words",
        // 546: a publish asks who states a claim's or a workflow's link.
        "epigraph_edges_source_link_hold",
    ];

    /// The function names [`OPERATOR_FUNCTION_GRANTS`] checks, read from each
    /// entry's SIGNATURE (`public.<name>(..)`), not its presence key: the
    /// act-taking overloads are keyed on another function's name.
    fn granted_function_names() -> BTreeSet<&'static str> {
        OPERATOR_FUNCTION_GRANTS
            .iter()
            .map(|(_, signature, _)| {
                let name = signature
                    .strip_prefix("public.")
                    .expect("a register signature is public-qualified");
                &name[..name
                    .find('(')
                    .expect("a register signature has an argument list")]
            })
            .collect()
    }

    /// The `CREATE [OR REPLACE] FUNCTION` header (up to the body's ` as `) of
    /// the LAST migration that creates `public.<name>`, normalised.
    fn latest_create_header(migs: &[Migration], name: &str) -> Option<(String, String)> {
        let mut found = None;
        for m in migs {
            for (i, n) in function_refs(&m.sql) {
                if n != name {
                    continue;
                }
                let before = m.sql[..i].trim_end();
                if before.ends_with("create or replace function")
                    || before.ends_with("create function")
                {
                    let tail = &m.sql[i..];
                    let end = tail.find(" as ").unwrap_or(tail.len());
                    found = Some((m.file.clone(), tail[..end].to_string()));
                }
            }
        }
        found
    }

    /// The deferred definers from [`GRANT_REGISTER_COMPLETE_FROM`] on that
    /// `granted` lacks and no exemption covers.
    fn deferred_definers_without_an_execute_expectation(granted: &BTreeSet<&str>) -> Vec<String> {
        DEFERRED_DEFINER_FUNCTIONS
            .iter()
            .filter(|(name, version)| {
                *version >= GRANT_REGISTER_COMPLETE_FROM
                    && !granted.contains(name)
                    && !GRANT_EXEMPT_TRIGGERS.contains(name)
            })
            .map(|(name, version)| format!("{name} (migration {version})"))
            .collect()
    }

    /// Commit 8737e31e found the grant register missing migration 180's two
    /// definers, so an application-role EXECUTE grant on either was invisible
    /// to `verify`. Every deferred definer from 161 on must carry an EXECUTE
    /// expectation (or be an exempt trigger function), so the next migration
    /// that adds a definer to the deferred list must also decide whether the
    /// request DSN may call it.
    #[test]
    fn every_deferred_definer_from_161_has_an_execute_expectation() {
        let missing = deferred_definers_without_an_execute_expectation(&granted_function_names());
        assert!(
            missing.is_empty(),
            "deferred definers with no EXECUTE expectation in OPERATOR_FUNCTION_GRANTS: \
             {missing:?}. Add each with its signature and whether epigraph_app must \
             EXECUTE it (read the migration's GRANT/REVOKE), so `verify` reports a stray \
             or a missing application-role grant; a trigger function goes in \
             GRANT_EXEMPT_TRIGGERS instead"
        );
    }

    /// 118's credential definers are the only way the request DSN rotates,
    /// revokes or consumes a credential, so each carries an EXECUTE
    /// expectation although it predates [`GRANT_REGISTER_COMPLETE_FROM`].
    #[test]
    fn every_118_definer_has_an_execute_expectation() {
        let granted = granted_function_names();
        let of_118: Vec<&str> = DEFERRED_DEFINER_FUNCTIONS
            .iter()
            .filter(|(_, version)| *version == 118)
            .map(|(name, _)| *name)
            .collect();
        assert_eq!(of_118.len(), 13, "118 re-owns 13 definers: {of_118:?}");
        let missing: Vec<&&str> = of_118.iter().filter(|n| !granted.contains(*n)).collect();
        assert!(
            missing.is_empty(),
            "118 definers with no EXECUTE expectation in OPERATOR_FUNCTION_GRANTS: {missing:?}"
        );
    }

    /// The argument types of a function, from the text between the parentheses of
    /// its `CREATE FUNCTION` or of a registered signature: names, modes and
    /// defaults dropped, `OUT` arguments left out, and one spelling per type.
    fn argument_types(args: &str) -> Vec<String> {
        let mut parts = vec![String::new()];
        let (mut depth, mut quoted) = (0, false);
        for c in args.chars() {
            match c {
                '\'' => quoted = !quoted,
                '(' | '[' if !quoted => depth += 1,
                ')' | ']' if !quoted => depth -= 1,
                ',' if !quoted && depth == 0 => {
                    parts.push(String::new());
                    continue;
                }
                _ => {}
            }
            parts.last_mut().expect("never empty").push(c);
        }
        let mut types = Vec::new();
        for part in &parts {
            let mut arg = part.trim();
            for default in [" default ", ":=", "="] {
                arg = arg.split(default).next().expect("a first piece").trim();
            }
            if arg.is_empty() || arg.starts_with("out ") {
                continue;
            }
            for mode in ["in ", "variadic "] {
                arg = arg.strip_prefix(mode).unwrap_or(arg);
            }
            let two_word_type = ["timestamp with", "double precision"]
                .iter()
                .any(|t| arg.starts_with(t));
            if !two_word_type {
                arg = arg.split_once(' ').map_or(arg, |(_name, ty)| ty);
            }
            let (base, array) = arg.strip_suffix("[]").map_or((arg, ""), |b| (b, "[]"));
            let base = match base {
                "timestamptz" => "timestamp with time zone",
                "int" | "int4" => "integer",
                "int8" => "bigint",
                "bool" => "boolean",
                "float8" => "double precision",
                other => other,
            };
            types.push(format!("{base}{array}"));
        }
        types
    }

    /// The first migration that creates each function, by name and argument types.
    fn first_creators(migs: &[Migration]) -> BTreeMap<(String, Vec<String>), i64> {
        let mut out = BTreeMap::new();
        for m in migs {
            for (i, name) in function_refs(&m.sql) {
                let before = m.sql[..i].trim_end();
                if !before.ends_with("create or replace function")
                    && !before.ends_with("create function")
                {
                    continue;
                }
                let tail = &m.sql[i..];
                let open = tail.find('(').expect("an argument list");
                let mut depth = 0;
                let close = tail[open..]
                    .find(|c| {
                        match c {
                            '(' => depth += 1,
                            ')' => depth -= 1,
                            _ => {}
                        }
                        depth == 0
                    })
                    .expect("a closed argument list");
                let types = argument_types(&tail[open + 1..open + close]);
                out.entry((name, types)).or_insert(m.version);
            }
        }
        out
    }

    /// Each registered signature, argument types included, resolves to the FIRST
    /// migration that creates it: an earlier number would fail a database that
    /// is only behind, a later one would pass over a lost function. No entry of
    /// the overload table is stale.
    #[test]
    fn every_registered_signature_names_the_migration_that_installs_it() {
        let creators = first_creators(&migrations());
        let mut bad = Vec::new();
        for (_, signature, _) in OPERATOR_FUNCTION_GRANTS {
            let registered = super::grant_signature_version(signature);
            let (name, args) = signature
                .strip_prefix("public.")
                .and_then(|s| s.strip_suffix(')'))
                .and_then(|s| s.split_once('('))
                .expect("a register signature is public.<name>(<types>)");
            let created = creators
                .get(&(name.to_string(), argument_types(args)))
                .copied();
            if created.is_none() || registered != created {
                bad.push(format!(
                    "{signature}: registered at {registered:?}, first created by {created:?}"
                ));
            }
        }
        for (signature, _) in super::GRANT_SIGNATURE_VERSIONS {
            if !OPERATOR_FUNCTION_GRANTS
                .iter()
                .any(|(_, s, _)| s == signature)
            {
                bad.push(format!("{signature}: not a registered signature"));
            }
        }
        assert!(bad.is_empty(), "{}", bad.join("\n"));
    }

    /// MUTATION PROBE: the ratchet is not vacuous. Dropping any one non-exempt
    /// deferred definer from the granted set is reported, by name.
    #[test]
    fn dropping_a_grant_expectation_is_reported() {
        let granted = granted_function_names();
        let mut probed = 0;
        for (name, version) in DEFERRED_DEFINER_FUNCTIONS {
            if *version < GRANT_REGISTER_COMPLETE_FROM || GRANT_EXEMPT_TRIGGERS.contains(name) {
                continue;
            }
            let mut without = granted.clone();
            without.remove(name);
            let missing = deferred_definers_without_an_execute_expectation(&without);
            assert_eq!(
                missing,
                vec![format!("{name} (migration {version})")],
                "removing {name}'s expectation must be reported, alone"
            );
            probed += 1;
        }
        assert!(probed > 50, "only {probed} deferred definers were probed");
    }

    /// Each exemption holds its reason: it is a deferred definer from 161 on,
    /// it has no grant expectation (an overlap would hide which rule applies),
    /// and the last migration that creates it declares it `RETURNS trigger`.
    #[test]
    fn grant_exemptions_are_trigger_functions_and_not_stale() {
        let migs = migrations();
        let granted = granted_function_names();
        let mut bad = Vec::new();
        for name in GRANT_EXEMPT_TRIGGERS {
            let deferred = DEFERRED_DEFINER_FUNCTIONS
                .iter()
                .any(|(n, v)| n == name && *v >= GRANT_REGISTER_COMPLETE_FROM);
            if !deferred {
                bad.push(format!(
                    "{name}: not a deferred definer from {GRANT_REGISTER_COMPLETE_FROM} on"
                ));
            }
            if granted.contains(name) {
                bad.push(format!("{name}: exempt AND in OPERATOR_FUNCTION_GRANTS"));
            }
            match latest_create_header(&migs, name) {
                None => bad.push(format!("{name}: no migration creates it")),
                Some((file, header)) if !header.contains(" returns trigger") => bad.push(format!(
                    "{name}: {file} creates it as `{header}`, not a trigger function"
                )),
                Some(_) => {}
            }
        }
        assert!(
            bad.is_empty(),
            "GRANT_EXEMPT_TRIGGERS entries that no longer hold their reason:\n{}",
            bad.join("\n")
        );
    }

    /// The expectations the completeness ratchet added (backlog a2b079a1) are
    /// checked by `verify`: at head they all pass; a stray application-role
    /// grant on a maintenance-only one (194's purge, 452's epoch bump) is
    /// reported, and so is a revoked grant on an app-callable one (193's role
    /// read).
    #[sqlx::test(migrations = "../../migrations")]
    async fn the_grant_check_reports_drift_on_the_ratchet_added_definers(pool: sqlx::PgPool) {
        assert_eq!(
            super::verify_operator_function_grants(&pool)
                .await
                .expect("check at head"),
            0,
            "a database migrated to head passes"
        );
        for (n, stmt) in [
            "GRANT EXECUTE ON FUNCTION public.epigraph_purge_mass_functions(uuid[], text) \
             TO epigraph_app",
            "GRANT EXECUTE ON FUNCTION public.epigraph_readable_set_bump(uuid[], uuid[]) \
             TO epigraph_app",
            "REVOKE EXECUTE ON FUNCTION public.epigraph_claim_is_compound(uuid) \
             FROM PUBLIC, epigraph_app",
        ]
        .into_iter()
        .enumerate()
        {
            sqlx::query(stmt).execute(&pool).await.expect(stmt);
            assert_eq!(
                super::verify_operator_function_grants(&pool)
                    .await
                    .expect("check"),
                n + 1,
                "drift is reported after: {stmt}"
            );
        }
    }
}

/// [`print_offenders`] names each tier-A table's key column by hand.
#[cfg(test)]
mod offender_key_tests {
    use super::{print_offenders, TIER_A};

    /// Every tier-A table can be listed: a table with no `id` column that is
    /// missing from the `claim_id` arm fails here with a missing-column error,
    /// not in the middle of an operator's `verify`.
    #[sqlx::test(migrations = "../../migrations")]
    async fn every_tier_a_table_has_the_key_column_the_listing_reads(pool: sqlx::PgPool) {
        let mut unreadable = Vec::new();
        for table in TIER_A {
            if let Err(e) = print_offenders(&pool, table).await {
                unreadable.push(format!("{table}: {e}"));
            }
        }
        assert!(unreadable.is_empty(), "{unreadable:#?}");
    }
}

/// [`MET_ENDPOINTS`] and [`REGISTRY_ENDPOINTS`] are hand copies of the arms of
/// `epigraph_node_tenancy`. Pin them against the latest migration that
/// re-states the oracle, so a new arm (or a dropped one) cannot leave
/// `settle_world_edges_with_private_endpoints` and `verify`'s registry check
/// meeting an endpoint as public that the database meets with its own row.
#[cfg(test)]
mod met_endpoints_tests {
    use super::{endpoint_side_sql, OracleArms, MET_ENDPOINTS, REGISTRY_ENDPOINTS};
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    /// The body of the LAST `CREATE [OR REPLACE] FUNCTION
    /// public.epigraph_node_tenancy` among the migrations (by version), with
    /// `--` comments removed, and that migration's file name.
    fn latest_oracle_body() -> (String, String) {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../migrations");
        let mut latest: Option<(i64, String, String)> = None;
        for entry in std::fs::read_dir(&dir).expect("read migrations/") {
            let path = entry.expect("dir entry").path();
            if path.extension().and_then(|e| e.to_str()) != Some("sql") {
                continue;
            }
            let file = path.file_name().unwrap().to_string_lossy().into_owned();
            let digits: String = file.chars().take_while(char::is_ascii_digit).collect();
            let Ok(version) = digits.parse::<i64>() else {
                continue;
            };
            let sql: String = std::fs::read_to_string(&path)
                .expect("read migration")
                .lines()
                .map(|l| l.find("--").map_or(l, |i| &l[..i]))
                .collect::<Vec<_>>()
                .join("\n");
            // The definition, not a REVOKE / ALTER naming the function.
            let Some(at) = ["CREATE OR REPLACE FUNCTION", "CREATE FUNCTION"]
                .iter()
                .find_map(|c| sql.find(&format!("{c} public.epigraph_node_tenancy(")))
            else {
                continue;
            };
            let rest = &sql[at..];
            let open = rest.find("$$").expect("oracle body opens with $$");
            let close = rest[open + 2..]
                .find("$$")
                .expect("oracle body closes with $$");
            let body = rest[open + 2..open + 2 + close].to_string();
            if latest.as_ref().is_none_or(|(v, _, _)| version > *v) {
                latest = Some((version, file, body));
            }
        }
        let (_, file, body) = latest.expect("some migration defines epigraph_node_tenancy");
        (file, body)
    }

    /// Every `p_type = '<type>'` arm of `body`.
    fn arms(body: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let mut rest = body;
        while let Some(i) = rest.find("p_type = '") {
            rest = &rest[i + "p_type = '".len()..];
            let end = rest.find('\'').expect("arm literal closes");
            out.insert(rest[..end].to_string());
            rest = &rest[end..];
        }
        out
    }

    #[test]
    fn met_endpoints_match_the_oracle_arms() {
        let (file, body) = latest_oracle_body();
        let oracle = arms(&body);
        assert!(
            oracle.contains("claim") && oracle.contains("evidence"),
            "CALIBRATION: the arm scan reads {file}'s oracle body; got {oracle:?}"
        );
        let met: BTreeSet<String> = MET_ENDPOINTS
            .iter()
            .map(|(ty, _, _)| (*ty).to_string())
            .collect();
        assert_eq!(
            met, oracle,
            "MET_ENDPOINTS must list exactly the endpoint types {file}'s \
             epigraph_node_tenancy meets with their own row"
        );
    }

    #[test]
    fn registry_endpoints_are_met_endpoints() {
        for (ty, table) in REGISTRY_ENDPOINTS {
            assert!(
                MET_ENDPOINTS
                    .iter()
                    .any(|(t, tb, _)| t == ty && tb == table),
                "REGISTRY_ENDPOINTS' ({ty}, {table}) is not in MET_ENDPOINTS"
            );
        }
    }

    /// The `agent` arm reads what the oracle's does (a scoped node's
    /// `scope_group_id`, as `group`), and only on a database that has it.
    #[test]
    fn the_agent_arm_reads_the_scope_and_only_where_the_oracle_has_it() {
        let all = OracleArms {
            papers: true,
            registries: true,
            agents: true,
            experiments: true,
            analyses: true,
        };
        let sql = endpoint_side_sql("source", "s", all);
        assert!(
            sql.contains("LEFT JOIN public.agents sg ON e2.source_type = 'agent'"),
            "{sql}"
        );
        assert!(sql.contains("sg.scope_group_id"), "{sql}");
        assert!(!sql.contains("sg.owner_group_id"), "{sql}");
        assert!(!sql.contains("sg.visibility"), "{sql}");
        let below_405 = OracleArms {
            agents: false,
            ..all
        };
        let sql = endpoint_side_sql("source", "s", below_405);
        assert!(!sql.contains("public.agents"), "{sql}");
        assert!(!sql.contains("scope_group_id"), "{sql}");
    }

    /// The `experiment` and `experiment_result` arms read each row's own pair,
    /// and only on a database whose oracle has them (426).
    #[test]
    fn the_experiment_arms_read_their_rows_and_only_where_the_oracle_has_them() {
        let all = OracleArms {
            papers: true,
            registries: true,
            agents: true,
            experiments: true,
            analyses: true,
        };
        let sql = endpoint_side_sql("target", "t", all);
        assert!(
            sql.contains("LEFT JOIN public.experiments tq ON e2.target_type = 'experiment'"),
            "{sql}"
        );
        assert!(
            sql.contains(
                "LEFT JOIN public.experiment_results tk ON e2.target_type = 'experiment_result'"
            ),
            "{sql}"
        );
        assert!(
            sql.contains("tq.owner_group_id") && sql.contains("tk.visibility"),
            "{sql}"
        );
        let below_426 = OracleArms {
            experiments: false,
            ..all
        };
        let sql = endpoint_side_sql("target", "t", below_426);
        assert!(!sql.contains("public.experiment"), "{sql}");
    }

    /// The `analysis` arm reads the row's own pair, and only on a database
    /// whose oracle has it (472).
    #[test]
    fn the_analysis_arm_reads_its_row_and_only_where_the_oracle_has_it() {
        let all = OracleArms {
            papers: true,
            registries: true,
            agents: true,
            experiments: true,
            analyses: true,
        };
        let sql = endpoint_side_sql("source", "s", all);
        assert!(
            sql.contains("LEFT JOIN public.analyses sy ON e2.source_type = 'analysis'"),
            "{sql}"
        );
        assert!(sql.contains("sy.owner_group_id"), "{sql}");
        let below_472 = OracleArms {
            analyses: false,
            ..all
        };
        let sql = endpoint_side_sql("source", "s", below_472);
        assert!(!sql.contains("public.analyses"), "{sql}");
    }
}
