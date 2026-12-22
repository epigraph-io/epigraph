//! Share-read latency spike (backlog 696a1906): a THROWAWAY prototype of the
//! three share reads, measured against their p95 gates on synthetic data at
//! production scale, before the share core is built.
//!
//! Nothing here is product code. The prototype lives in a scratch schema,
//! `share_spike`, created inside the `#[sqlx::test]` database (no migration, no
//! `src/` change), and goes away with that database. It models the shape the
//! share core is planned to have, so that the numbers mean something:
//!
//! * `share_spike.my_live_shares()`: a `SECURITY DEFINER`, `STABLE` set of the
//!   live shares whose grantee group holds the SESSION principal
//!   (`public.epigraph_principal_id()`), with a pinned `search_path`. Every
//!   read names it as `(SELECT ...)`, so it runs once per statement.
//! * `share_spike.share_eligible(kind, id)`: the hold guard (not current, sealed,
//!   pinned), a non-inlinable definer called per row, as the single
//!   eligibility guard would be. Each policy shape below has its own form of
//!   the guard; the claims policy AND every read apply it.
//! * Row security on every member table, `TO epigraph_app`, keyed on
//!   `share_members` and the live shares; the `share_members` policy names no
//!   member table.
//! * Three `SECURITY INVOKER` read functions with pinned search paths, run on
//!   a connection that is `SET ROLE epigraph_app` with a principal stamped:
//!   `read_share_claims` (a 100-row keyset page through the member probe and
//!   the liveness check), `recall_in_share` (an EXACT scan: every member's
//!   distance is computed in a materialized CTE, so no vector index can serve
//!   it), and `share_fold_inputs` (the subgraph of ELIGIBLE members to a
//!   depth, with only the BBAs whose evidence is a member of THIS share or
//!   public). Each applies the shape's eligibility guard to every member row,
//!   public ones included, so a held member reads and folds as a non-member.
//! * A Rust in-memory evaluator for per-share belief over the fold inputs:
//!   memoised recursion in canonical (id) order, each edge factor rebuilt from
//!   the source's per-share belief, an edge that closes a cycle vacuous, BBAs
//!   combined with `epigraph_ds::combination::dempster_combine`.
//!
//! Two kinds of test:
//!
//! 1. Small, always-run tests that the prototype reads return what the share
//!    semantics require (only eligible live members of the named share; the
//!    exact top-k; belief from this share's inputs only, cycles vacuous, depth
//!    bounded; a held member, public or not, absent from every read and
//!    folding as a non-member), under EVERY policy shape below. Without them a measured number
//!    could be the cost of a wrong query.
//! 2. `share_read_p95s_against_the_gates_as_designed_and_remedied`
//!    (`#[ignore]`, heavy: about 2.5 minutes, most of it an HNSW build). It runs
//!    weekly in `.github/workflows/scale-advisory.yml`; run it by hand with
//!    `cargo test -p epigraph-db --test share_latency_spike -- --ignored --nocapture`.
//!    It asserts what does not depend on the machine (the recall plan uses no
//!    vector index, the vectors are TOASTed, every read returns its full
//!    result) and PRINTS each p95 with its PASS/MISS verdict without asserting
//!    it, since a shared runner's timings are not the code's.
//!    It seeds 10,000 share members with 1536-d embeddings (TOASTed, as in
//!    production) among 20,000 claims, a global HNSW index like the one on
//!    `claims.embedding`, and a result claim carrying 200 BBAs over a layered
//!    member subgraph 8 deep, then prints p50/p95/max for each read under each
//!    policy shape. Gates: p95 <= 50 ms for the page, <= 200 ms for recall and
//!    for belief.
//!
//! # Result (2026-12-14; PostgreSQL 16, pgvector 0.8; CI database; debug build)
//!
//! p95 in ms, one run, with every read applying the shape's eligibility guard
//! itself (page, recall, and each node of the belief walk):
//!
//! | policy shape       | recall 10k | recall 5k | page 100 | belief d1 / d4 / d8 |
//! |--------------------|-----------:|----------:|---------:|--------------------:|
//! | `AsDesigned`       | 420 MISS   | 215 MISS  | 6        | 15 / 39 / 94        |
//! | `InitPlanLiveness` | 346 MISS   | 191       | 9        | 14 / 33 / 68        |
//! | `SetBased`         | 93         | 74        | 45       | 79 / 88 / 104       |
//! | `HeldSet`          | 76         | 39        | 6        | 16 / 26 / 42        |
//! | no row security    | 50         |           |          |                     |
//!
//! ("no row security" is `HeldSet`'s `recall_in_share` called by the table
//! owner: row security bypassed, only the read's own set-based guard left.)
//!
//! An earlier run of the same harness, in which the reads leaned on the
//! claims policy for eligibility (so a public held member leaked onto a page,
//! into recall and into belief), measured recall 10k at 277-285 (`AsDesigned`)
//! and 72-84 (`SetBased`) and the `SetBased` page at 25-32: as designed, the
//! per-row guard is now paid twice for a private row, once by the policy and
//! once by the read.
//!
//! * The exact scan itself is not what misses the gate: the same recall with row
//!   security bypassed is about 50 ms for 10k members. The miss is the per-row
//!   cost of the guard (about 42 us a member as designed, policy plus read):
//!   `m.share_id IN (SELECT my_live_shares())` inside the correlated member
//!   probe re-runs the liveness function per row (`ProjectSet ... loops=10000`
//!   in the plan), and the eligibility definer is called per row.
//! * Written as an uncorrelated scalar sub-select (`= ANY ((SELECT
//!   array_agg(..))::uuid[])`), the liveness set is an InitPlan run once per
//!   statement, even inside the probe. Replacing the per-row eligibility call by
//!   inline tests of the row's own hold columns plus one hashed set of
//!   table-held shared members (`HeldSet`) meets every gate. `SetBased` (one
//!   hashed set of every eligible shared claim) also passes, but every read
//!   that applies its guard builds that set over ALL the reader's live shares:
//!   its page (45 ms) is near its gate and its belief at depth 1 costs 79 ms,
//!   and both grow with the reader's shares, not with the page or the walk.
//! * Neither shape removes the size limit; it raises it. `HeldSet` recall meets
//!   the 200 ms gate at 15,000 members (p95 142 ms) and misses it at 25,000
//!   (257 ms with every page in a 3 GB `shared_buffers`, 309 ms with the
//!   default 128 MB, which 25,000 vectors overflow). As
//!   designed, recall is at the gate or over it at 5,000 members (p95 198-278
//!   ms across runs), over it at 10,000 (254-444 ms) and at 15,000 (649 ms).
//!   These sizes were measured on 4 vCPUs, one reader at a time.
//! * Ruling (backlog 696a1906): the share core keeps the `AsDesigned` shape and
//!   its single eligibility guard, and its recall is exempt from the 200 ms
//!   gate. The page and belief gates still apply. A recall MISS printed for
//!   `AsDesigned` is therefore expected.
//! * The naive `ORDER BY embedding <=> q LIMIT k` is planned onto the global
//!   HNSW index and returned 0 to 3 of the exact top 10 members across runs.
//!   The data here is uniform random 1536-d vectors, on which approximate
//!   search is weak anyway, and half the claims are members, so the run does
//!   not isolate how much of the loss is the membership filter dropping index
//!   candidates. The conclusion stands on the filter argument alone: an index
//!   over the whole table yields at most ef_search rows of it, the filter then
//!   drops the non-members, and nothing bounds what is left. Share recall must
//!   not be answerable from a global vector index; `RECALL_BODY` scores every
//!   member inside a materialized CTE.
//! * Per-share belief at depth 8 (672 BBAs, 464 edges folded, one statement
//!   plus the Rust evaluation in a DEBUG build), with the guard on every
//!   node of the walk, is under half its gate in every shape.
//!
//! The verdicts at 10,000 members do not change with a release build, with JIT
//! off, or when the reader holds five more live shares of the same members
//! (`HeldSet`: recall 105 ms, page 17 ms).
//!
//! Not measured here: production hardware and cache state, concurrent readers,
//! and the real overlap of members across shares, claim count and BBA depth
//! distribution.
//!
//! Not modelled here, so the prototype's costs are lower bounds where they
//! would add work:
//!
//! * The planned guard's other holds. The prototype models three (current,
//!   sealed, pinned); the planned guard has more, several of them table-based,
//!   and `HeldSet` would carry one hashed set per table-based hold.
//! * A guard bound to the caller. `share_eligible` answers for any claim id to
//!   anyone who may execute it (an existence oracle: true for a real id, false
//!   for a random one); a safe per-row guard would also test the caller's
//!   shares, a further per-row cost for `AsDesigned`. `HeldSet`'s and
//!   `SetBased`'s definers are already bound to the caller's live shares.
//! * The rule that a BBA counts only when EVERY referent is shared: the fold
//!   checks only the evidence referent.
//! * The withheld marker and its propagation, and the dependence grouping
//!   of BBAs before combination.
//! * The fold inputs' access path. Here `share_fold_inputs` is an invoker
//!   function over row-secured `bbas` and `evidence`, and the `bbas` policy
//!   does not test the evidence (a direct `SELECT` returns a BBA on unshared
//!   evidence); the planned path is an internal maintenance-owned definer that
//!   never exposes raw masses, which this shape must not be carried into.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::{Duration, Instant};

use epigraph_ds::combination::dempster_combine;
use epigraph_ds::measures::belief;
use epigraph_ds::{FocalElement, FrameOfDiscernment, MassFunction};
use sqlx::{ConnectOptions, Executor, PgConnection, PgPool, Row};
use uuid::Uuid;

const DIM: usize = 1536;
const PAGE_GATE: Duration = Duration::from_millis(50);
const RECALL_GATE: Duration = Duration::from_millis(200);
const BELIEF_GATE: Duration = Duration::from_millis(200);

// ---------------------------------------------------------------------------
// The prototype schema
// ---------------------------------------------------------------------------

const PROTOTYPE_TABLES: &str = r"
CREATE SCHEMA share_spike;

CREATE TABLE share_spike.memberships (
    group_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    live     boolean NOT NULL DEFAULT true,
    PRIMARY KEY (agent_id, group_id)
);

CREATE TABLE share_spike.shares (
    id               uuid PRIMARY KEY,
    owner_group_id   uuid NOT NULL,
    grantee_group_id uuid NOT NULL,
    state            text NOT NULL CHECK (state IN ('pending', 'active', 'frozen', 'revoked')),
    expires_at       timestamptz NOT NULL
);

CREATE TABLE share_spike.share_members (
    share_id    uuid NOT NULL REFERENCES share_spike.shares (id),
    member_kind text NOT NULL CHECK (member_kind IN ('claim', 'edge', 'evidence')),
    member_id   uuid NOT NULL,
    added_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (share_id, member_kind, member_id)
);
CREATE INDEX share_members_by_member ON share_spike.share_members (member_kind, member_id);

CREATE TABLE share_spike.claims (
    id             uuid PRIMARY KEY,
    owner_group_id uuid NOT NULL,
    visibility     text NOT NULL DEFAULT 'private',
    is_current     boolean NOT NULL DEFAULT true,
    sealed         boolean NOT NULL DEFAULT false,
    content        text NOT NULL,
    properties     jsonb NOT NULL DEFAULT '{}'::jsonb,
    truth_value    double precision,
    embedding      public.vector(1536),
    created_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE share_spike.pins (claim_id uuid PRIMARY KEY);

CREATE TABLE share_spike.evidence (
    id             uuid PRIMARY KEY,
    owner_group_id uuid NOT NULL,
    visibility     text NOT NULL DEFAULT 'private'
);

CREATE TABLE share_spike.edges (
    id             uuid PRIMARY KEY,
    source_id      uuid NOT NULL,
    target_id      uuid NOT NULL,
    strength       double precision NOT NULL,
    owner_group_id uuid NOT NULL,
    visibility     text NOT NULL DEFAULT 'private'
);
CREATE INDEX edges_by_target ON share_spike.edges (target_id);

CREATE TABLE share_spike.bbas (
    id             uuid PRIMARY KEY,
    claim_id       uuid NOT NULL,
    evidence_id    uuid NOT NULL,
    masses         jsonb NOT NULL,
    owner_group_id uuid NOT NULL,
    retracted      boolean NOT NULL DEFAULT false
);
CREATE INDEX bbas_by_claim ON share_spike.bbas (claim_id);
";

const PROTOTYPE_GUARDS: &str = r"
CREATE FUNCTION share_spike.my_live_shares() RETURNS SETOF uuid
LANGUAGE sql STABLE SECURITY DEFINER ROWS 4
SET search_path = pg_catalog, pg_temp AS $$
    SELECT s.id
      FROM share_spike.shares s
     WHERE s.state = 'active'
       AND s.expires_at > now()
       AND EXISTS (SELECT 1 FROM share_spike.memberships m
                    WHERE m.group_id = s.grantee_group_id
                      AND m.agent_id = public.epigraph_principal_id()
                      AND m.live)
$$;

CREATE FUNCTION share_spike.share_eligible(p_kind text, p_id uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT CASE p_kind
        WHEN 'claim' THEN
            EXISTS (SELECT 1 FROM share_spike.claims c
                     WHERE c.id = p_id AND c.is_current AND NOT c.sealed)
            AND NOT EXISTS (SELECT 1 FROM share_spike.pins p WHERE p.claim_id = p_id)
        ELSE true
    END
$$;

-- The set-based form of the same guard (variant SetBased): every eligible
-- claim member of the caller's live shares, computed once per statement.
CREATE FUNCTION share_spike.eligible_shared_claims() RETURNS SETOF uuid
LANGUAGE sql STABLE SECURITY DEFINER ROWS 10000
SET search_path = pg_catalog, pg_temp AS $$
    SELECT DISTINCT m.member_id
      FROM share_spike.share_members m
      JOIN share_spike.claims c ON c.id = m.member_id
     WHERE m.member_kind = 'claim'
       AND m.share_id IN (SELECT share_spike.my_live_shares())
       AND c.is_current AND NOT c.sealed
       AND NOT EXISTS (SELECT 1 FROM share_spike.pins p WHERE p.claim_id = c.id)
$$;

-- The held set (variant HeldSet): members of the caller's live shares held
-- by a table-based mechanism (here, a pin), once per statement. Holds that
-- are columns of the row itself are tested inline by the policy instead.
CREATE FUNCTION share_spike.held_shared_claims() RETURNS SETOF uuid
LANGUAGE sql STABLE SECURITY DEFINER ROWS 100
SET search_path = pg_catalog, pg_temp AS $$
    SELECT DISTINCT p.claim_id
      FROM share_spike.pins p
      JOIN share_spike.share_members m
        ON m.member_kind = 'claim' AND m.member_id = p.claim_id
     WHERE m.share_id IN (SELECT share_spike.my_live_shares())
$$;

ALTER TABLE share_spike.shares        ENABLE ROW LEVEL SECURITY;
ALTER TABLE share_spike.share_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE share_spike.claims        ENABLE ROW LEVEL SECURITY;
ALTER TABLE share_spike.evidence      ENABLE ROW LEVEL SECURITY;
ALTER TABLE share_spike.edges         ENABLE ROW LEVEL SECURITY;
ALTER TABLE share_spike.bbas          ENABLE ROW LEVEL SECURITY;

GRANT USAGE ON SCHEMA share_spike TO epigraph_app;
GRANT SELECT ON share_spike.shares, share_spike.share_members, share_spike.claims,
                share_spike.evidence, share_spike.edges, share_spike.bbas
    TO epigraph_app;
";

/// The row-security policy set, in three shapes. The spike measures each and
/// runs every semantic test under each, so a faster shape cannot be faster by
/// being wrong.
#[derive(Clone, Copy, Debug)]
enum Policies {
    /// As planned: `m.share_id IN (SELECT my_live_shares())` inside each
    /// member probe, and the eligibility definer called per row.
    AsDesigned,
    /// The liveness set as an uncorrelated scalar sub-select, which the
    /// planner runs once per statement as an InitPlan, even inside a
    /// correlated member probe.
    InitPlanLiveness,
    /// `InitPlanLiveness`, and the claims policy tests membership in ONE
    /// hashed set of eligible shared claims instead of a per-row probe and a
    /// per-row eligibility call.
    SetBased,
    /// `InitPlanLiveness` for the member probe; the holds that are columns
    /// of the claim row tested inline; the table-based holds as ONE hashed
    /// set of held shared claims, so no per-row function call remains.
    HeldSet,
}

impl Policies {
    const ALL: [Self; 4] = [
        Self::AsDesigned,
        Self::InitPlanLiveness,
        Self::SetBased,
        Self::HeldSet,
    ];
}

/// The eligibility guard on the claim row aliased `a`, in the shape's own
/// form. The read functions apply it themselves, to every member row, public
/// ones included: the claims policy's `visibility = 'public'` arm admits a
/// public row whatever its holds, and a production claims policy has other
/// arms (owner, group) besides, so a share read never leans on row security
/// for eligibility.
fn claim_eligible(v: Policies, a: &str) -> String {
    match v {
        Policies::AsDesigned | Policies::InitPlanLiveness => {
            format!("share_spike.share_eligible('claim', {a}.id)")
        }
        Policies::SetBased => format!("{a}.id IN (SELECT share_spike.eligible_shared_claims())"),
        Policies::HeldSet => format!(
            "{a}.is_current AND NOT {a}.sealed \
             AND NOT ({a}.id IN (SELECT share_spike.held_shared_claims()))"
        ),
    }
}

fn policies_sql(v: Policies) -> String {
    let live = match v {
        Policies::AsDesigned => "IN (SELECT share_spike.my_live_shares())",
        Policies::InitPlanLiveness | Policies::SetBased | Policies::HeldSet => {
            "= ANY ((SELECT array_agg(s) FROM share_spike.my_live_shares() s)::uuid[])"
        }
    };
    let claim_member = match v {
        Policies::SetBased => {
            "claims.id IN (SELECT share_spike.eligible_shared_claims())".to_string()
        }
        Policies::AsDesigned | Policies::InitPlanLiveness | Policies::HeldSet => format!(
            "EXISTS (SELECT 1 FROM share_spike.share_members m \
                      WHERE m.member_kind = 'claim' AND m.member_id = claims.id \
                        AND m.share_id {live}) \
             AND {}",
            claim_eligible(v, "claims")
        ),
    };
    format!(
        r"
DROP POLICY IF EXISTS share_reader ON share_spike.shares;
DROP POLICY IF EXISTS share_reader ON share_spike.share_members;
DROP POLICY IF EXISTS share_reader ON share_spike.claims;
DROP POLICY IF EXISTS share_reader ON share_spike.evidence;
DROP POLICY IF EXISTS share_reader ON share_spike.edges;
DROP POLICY IF EXISTS share_reader ON share_spike.bbas;

CREATE POLICY share_reader ON share_spike.shares FOR SELECT TO epigraph_app
    USING (id {live});

-- Names no member table.
CREATE POLICY share_reader ON share_spike.share_members FOR SELECT TO epigraph_app
    USING (share_id {live});

CREATE POLICY share_reader ON share_spike.claims FOR SELECT TO epigraph_app
    USING (visibility = 'public' OR ({claim_member}));

CREATE POLICY share_reader ON share_spike.evidence FOR SELECT TO epigraph_app
    USING (visibility = 'public'
        OR EXISTS (SELECT 1 FROM share_spike.share_members m
                    WHERE m.member_kind = 'evidence' AND m.member_id = evidence.id
                      AND m.share_id {live}));

CREATE POLICY share_reader ON share_spike.edges FOR SELECT TO epigraph_app
    USING (visibility = 'public'
        OR EXISTS (SELECT 1 FROM share_spike.share_members m
                    WHERE m.member_kind = 'edge' AND m.member_id = edges.id
                      AND m.share_id {live}));

CREATE POLICY share_reader ON share_spike.bbas FOR SELECT TO epigraph_app
    USING (NOT retracted
        AND EXISTS (SELECT 1 FROM share_spike.share_members m
                     WHERE m.member_kind = 'claim' AND m.member_id = bbas.claim_id
                       AND m.share_id {live}));
"
    )
}

/// Installs shape `v`: its row-security policies and the read functions with
/// its eligibility guard.
async fn apply_policies(pool: &PgPool, v: Policies) {
    let sql = policies_sql(v) + &read_functions_sql(v);
    sqlx::raw_sql(&sql)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("policies {v:?}: {e}"));
}

/// The page body: the member probe (`m.share_id = $1`), the per-statement
/// liveness check, the eligibility guard (`ELIGIBLE(c)`, see [`body`]),
/// keyset continuation on the member id. No owner cache column
/// (`truth_value`) is projected. `$1` share, `$2` after-key, `$3` limit.
const READ_PAGE_BODY: &str = r"
SELECT c.id, c.content, c.properties, c.created_at
  FROM share_spike.share_members m
  JOIN share_spike.claims c ON c.id = m.member_id
 WHERE m.share_id = $1
   AND m.member_kind = 'claim'
   AND $1 IN (SELECT share_spike.my_live_shares())
   AND ELIGIBLE(c)
   AND m.member_id > COALESCE($2, '00000000-0000-0000-0000-000000000000'::uuid)
 ORDER BY m.member_id
 LIMIT $3
";

/// The recall body. EXACT by construction: the distance of every visible
/// member is computed inside a MATERIALIZED CTE, so the planner cannot answer
/// the ORDER BY from a vector index (an HNSW scan plus a membership filter
/// would return at most ef_search candidates, most of them not members).
/// `$1` share, `$2` query vector, `$3` k.
const RECALL_BODY: &str = r"
WITH scored AS MATERIALIZED (
    SELECT c.id, (c.embedding OPERATOR(public.<=>) $2::public.vector) AS distance
      FROM share_spike.share_members m
      JOIN share_spike.claims c ON c.id = m.member_id
     WHERE m.share_id = $1
       AND m.member_kind = 'claim'
       AND $1 IN (SELECT share_spike.my_live_shares())
       AND ELIGIBLE(c)
       AND c.embedding IS NOT NULL
)
SELECT id, distance FROM scored ORDER BY distance, id LIMIT $3
";

/// The naive recall form a reviewer might write. Used only by the heavy test
/// to report whether the planner would answer it from the global HNSW index.
const RECALL_NAIVE_BODY: &str = r"
SELECT c.id, (c.embedding OPERATOR(public.<=>) $2::public.vector) AS distance
  FROM share_spike.share_members m
  JOIN share_spike.claims c ON c.id = m.member_id
 WHERE m.share_id = $1
   AND m.member_kind = 'claim'
   AND $1 IN (SELECT share_spike.my_live_shares())
   AND ELIGIBLE(c)
   AND c.embedding IS NOT NULL
 ORDER BY c.embedding OPERATOR(public.<=>) $2::public.vector
 LIMIT $3
";

/// The fold inputs of one claim in one share: the member subgraph walked
/// backwards from the claim over member edges whose source is an ELIGIBLE
/// member, to depth `$3` (a held claim is neither the walk's root nor one of
/// its nodes, so it folds exactly as a non-member does); then every member
/// edge among those nodes and every unretracted BBA on them whose evidence is
/// a member of `$1` or public.
const FOLD_INPUTS_BODY: &str = r"
WITH RECURSIVE
live AS MATERIALIZED (
    SELECT 1 AS ok WHERE $1 IN (SELECT share_spike.my_live_shares())
),
walk(node, depth) AS (
    SELECT m.member_id, 0
      FROM share_spike.share_members m
      JOIN share_spike.claims c ON c.id = m.member_id
     WHERE m.share_id = $1 AND m.member_kind = 'claim' AND m.member_id = $2
       AND ELIGIBLE(c)
       AND EXISTS (SELECT 1 FROM live)
    UNION
    SELECT e.source_id, w.depth + 1
      FROM walk w
      JOIN share_spike.edges e ON e.target_id = w.node
      JOIN share_spike.share_members me
        ON me.share_id = $1 AND me.member_kind = 'edge' AND me.member_id = e.id
      JOIN share_spike.share_members ms
        ON ms.share_id = $1 AND ms.member_kind = 'claim' AND ms.member_id = e.source_id
      JOIN share_spike.claims cs ON cs.id = e.source_id
     WHERE w.depth < $3
       AND ELIGIBLE(cs)
),
nodes AS MATERIALIZED (SELECT DISTINCT node FROM walk)
SELECT 'edge'::text AS kind, e.target_id AS node, e.source_id AS other,
       e.strength AS strength, NULL::jsonb AS masses
  FROM share_spike.edges e
  JOIN nodes t ON t.node = e.target_id
  JOIN nodes s ON s.node = e.source_id
  JOIN share_spike.share_members me
    ON me.share_id = $1 AND me.member_kind = 'edge' AND me.member_id = e.id
UNION ALL
SELECT 'bba'::text, b.claim_id, b.id, NULL::double precision, b.masses
  FROM share_spike.bbas b
  JOIN nodes n ON n.node = b.claim_id
  JOIN share_spike.evidence ev ON ev.id = b.evidence_id
 WHERE NOT b.retracted
   AND (ev.visibility = 'public'
        OR EXISTS (SELECT 1 FROM share_spike.share_members mv
                    WHERE mv.share_id = $1 AND mv.member_kind = 'evidence'
                      AND mv.member_id = ev.id))
";

/// A read body for shape `v`: each `ELIGIBLE(<alias>)` becomes that shape's
/// eligibility guard on the claim row `<alias>`.
fn body(template: &str, v: Policies) -> String {
    ["c", "cs"].iter().fold(template.to_string(), |t, a| {
        t.replace(&format!("ELIGIBLE({a})"), &claim_eligible(v, a))
    })
}

fn read_functions_sql(v: Policies) -> String {
    let page = body(READ_PAGE_BODY, v);
    let recall = body(RECALL_BODY, v);
    let fold = body(FOLD_INPUTS_BODY, v);
    format!(
        r"
CREATE OR REPLACE FUNCTION share_spike.read_share_claims(uuid, uuid, integer)
RETURNS TABLE (id uuid, content text, properties jsonb, created_at timestamptz)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $fn$ {page} $fn$;

CREATE OR REPLACE FUNCTION share_spike.recall_in_share(uuid, public.vector, integer)
RETURNS TABLE (id uuid, distance double precision)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $fn$ {recall} $fn$;

CREATE OR REPLACE FUNCTION share_spike.share_fold_inputs(uuid, uuid, integer)
RETURNS TABLE (kind text, node uuid, other uuid, strength double precision, masses jsonb)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $fn$ {fold} $fn$;

GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA share_spike TO epigraph_app;
"
    )
}

/// The global vector index, as `claims.embedding` has one in production.
const HNSW_INDEX: &str = "CREATE INDEX IF NOT EXISTS claims_embedding_hnsw ON share_spike.claims \
     USING hnsw (embedding public.vector_cosine_ops)";

async fn install_prototype(pool: &PgPool) {
    sqlx::raw_sql(PROTOTYPE_TABLES)
        .execute(pool)
        .await
        .expect("prototype tables");
    sqlx::raw_sql(PROTOTYPE_GUARDS)
        .execute(pool)
        .await
        .expect("prototype guards and policies");
    apply_policies(pool, Policies::AsDesigned).await;
}

// ---------------------------------------------------------------------------
// Fixture helpers
// ---------------------------------------------------------------------------

struct Parties {
    owner_group: Uuid,
    grantee_group: Uuid,
    reader: Uuid,
    outsider: Uuid,
}

async fn seed_parties(pool: &PgPool) -> Parties {
    let p = Parties {
        owner_group: Uuid::new_v4(),
        grantee_group: Uuid::new_v4(),
        reader: Uuid::new_v4(),
        outsider: Uuid::new_v4(),
    };
    sqlx::query(
        "INSERT INTO share_spike.memberships (group_id, agent_id) VALUES ($1, $2), ($3, $4)",
    )
    .bind(p.grantee_group)
    .bind(p.reader)
    .bind(p.owner_group)
    .bind(p.outsider)
    .execute(pool)
    .await
    .expect("memberships");
    p
}

async fn seed_share(pool: &PgPool, p: &Parties, state: &str, expires_in_days: i32) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO share_spike.shares (id, owner_group_id, grantee_group_id, state, expires_at) \
         VALUES ($1, $2, $3, $4, now() + make_interval(days => $5))",
    )
    .bind(id)
    .bind(p.owner_group)
    .bind(p.grantee_group)
    .bind(state)
    .bind(expires_in_days)
    .execute(pool)
    .await
    .expect("share");
    id
}

async fn add_member(pool: &PgPool, share: Uuid, kind: &str, id: Uuid) {
    sqlx::query(
        "INSERT INTO share_spike.share_members (share_id, member_kind, member_id) VALUES ($1, $2, $3)",
    )
    .bind(share)
    .bind(kind)
    .bind(id)
    .execute(pool)
    .await
    .expect("member");
}

async fn seed_claim(pool: &PgPool, owner: Uuid, embedding: Option<&[f32]>) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO share_spike.claims (id, owner_group_id, content, embedding) \
         VALUES ($1, $2, 'spike claim ' || $1::text, $3::real[]::public.vector)",
    )
    .bind(id)
    .bind(owner)
    .bind(embedding.map(<[f32]>::to_vec))
    .execute(pool)
    .await
    .expect("claim");
    id
}

/// Holds and visibility changes, as the table owner.
async fn on_claim(pool: &PgPool, sql: &str, id: Uuid) {
    sqlx::query(sql)
        .bind(id)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
}

async fn pin(pool: &PgPool, id: Uuid) {
    on_claim(
        pool,
        "INSERT INTO share_spike.pins (claim_id) VALUES ($1)",
        id,
    )
    .await;
}

async fn seal(pool: &PgPool, id: Uuid) {
    on_claim(
        pool,
        "UPDATE share_spike.claims SET sealed = true WHERE id = $1",
        id,
    )
    .await;
}

async fn publish(pool: &PgPool, id: Uuid) {
    on_claim(
        pool,
        "UPDATE share_spike.claims SET visibility = 'public' WHERE id = $1",
        id,
    )
    .await;
}

/// A connection running as the application role with `principal` stamped as
/// the session principal: what the service's share tools would run on.
async fn reader_conn(pool: &PgPool, principal: Uuid) -> PgConnection {
    let mut conn = pool
        .connect_options()
        .connect()
        .await
        .expect("reader connection");
    conn.execute("SET ROLE epigraph_app")
        .await
        .expect("SET ROLE epigraph_app");
    sqlx::query("SELECT set_config('epigraph.principal_id', $1, false)")
        .bind(principal.to_string())
        .execute(&mut conn)
        .await
        .expect("stamp principal");
    conn
}

async fn read_page(
    conn: &mut PgConnection,
    share: Uuid,
    after: Option<Uuid>,
    limit: i32,
) -> Vec<Uuid> {
    sqlx::query_scalar("SELECT id FROM share_spike.read_share_claims($1, $2, $3)")
        .bind(share)
        .bind(after)
        .bind(limit)
        .fetch_all(conn)
        .await
        .expect("read_share_claims")
}

async fn recall(conn: &mut PgConnection, share: Uuid, query: &[f32], k: i32) -> Vec<Uuid> {
    sqlx::query_scalar(
        "SELECT id FROM share_spike.recall_in_share($1, $2::real[]::public.vector, $3)",
    )
    .bind(share)
    .bind(query.to_vec())
    .bind(k)
    .fetch_all(conn)
    .await
    .expect("recall_in_share")
}

// ---------------------------------------------------------------------------
// The prototype per-share belief evaluator
// ---------------------------------------------------------------------------

fn binary_frame() -> FrameOfDiscernment {
    FrameOfDiscernment::new("spike", vec!["holds".into(), "fails".into()]).expect("frame")
}

fn holds() -> FocalElement {
    FocalElement::positive(BTreeSet::from([0]))
}

#[derive(Default)]
struct FoldInputs {
    /// target -> (source, strength), sorted by source id.
    edges: BTreeMap<Uuid, Vec<(Uuid, f64)>>,
    /// claim -> BBAs, sorted by BBA id.
    bbas: BTreeMap<Uuid, Vec<(Uuid, MassFunction)>>,
}

async fn fetch_fold_inputs(
    conn: &mut PgConnection,
    frame: &FrameOfDiscernment,
    share: Uuid,
    claim: Uuid,
    depth: i32,
) -> FoldInputs {
    let rows = sqlx::query(
        "SELECT kind, node, other, strength, masses FROM share_spike.share_fold_inputs($1, $2, $3)",
    )
    .bind(share)
    .bind(claim)
    .bind(depth)
    .fetch_all(conn)
    .await
    .expect("share_fold_inputs");
    let mut out = FoldInputs::default();
    for r in rows {
        let kind: String = r.get("kind");
        let node: Uuid = r.get("node");
        let other: Uuid = r.get("other");
        if kind == "edge" {
            let strength: f64 = r.get("strength");
            out.edges.entry(node).or_default().push((other, strength));
        } else {
            let masses: serde_json::Value = r.get("masses");
            let m = MassFunction::from_json_masses(frame.clone(), &masses).expect("masses");
            out.bbas.entry(node).or_default().push((other, m));
        }
    }
    for v in out.edges.values_mut() {
        v.sort_by_key(|e| e.0);
    }
    for v in out.bbas.values_mut() {
        v.sort_by_key(|e| e.0);
    }
    out
}

struct Evaluator<'a> {
    frame: &'a FrameOfDiscernment,
    inputs: &'a FoldInputs,
    memo: HashMap<Uuid, MassFunction>,
    on_stack: HashSet<Uuid>,
}

impl Evaluator<'_> {
    fn visit(&mut self, node: Uuid) -> MassFunction {
        if let Some(m) = self.memo.get(&node) {
            return m.clone();
        }
        self.on_stack.insert(node);
        let mut m = MassFunction::vacuous(self.frame.clone());
        if let Some(bbas) = self.inputs.bbas.get(&node) {
            for (_, b) in bbas {
                m = dempster_combine(&m, b).expect("combine BBA");
            }
        }
        if let Some(edges) = self.inputs.edges.get(&node) {
            for &(source, strength) in edges {
                if self.on_stack.contains(&source) {
                    // The edge closes a cycle: vacuous.
                    continue;
                }
                let src = self.visit(source);
                let factor = MassFunction::simple(
                    self.frame.clone(),
                    BTreeSet::from([0]),
                    (strength * belief(&src, &holds())).clamp(0.0, 1.0),
                )
                .expect("edge factor");
                m = dempster_combine(&m, &factor).expect("combine edge factor");
            }
        }
        self.on_stack.remove(&node);
        self.memo.insert(node, m.clone());
        m
    }
}

/// Per-share belief of `claim` in `share` to member-subgraph `depth`: one
/// fold-inputs statement, then the in-memory evaluation.
async fn shared_belief(
    conn: &mut PgConnection,
    frame: &FrameOfDiscernment,
    share: Uuid,
    claim: Uuid,
    depth: i32,
) -> f64 {
    let inputs = fetch_fold_inputs(conn, frame, share, claim, depth).await;
    let mut ev = Evaluator {
        frame,
        inputs: &inputs,
        memo: HashMap::new(),
        on_stack: HashSet::new(),
    };
    let m = ev.visit(claim);
    belief(&m, &holds())
}

fn simple_json(frame: &FrameOfDiscernment, mass: f64) -> String {
    MassFunction::simple(frame.clone(), BTreeSet::from([0]), mass)
        .expect("simple")
        .masses_to_json()
        .to_string()
}

fn negative_json(frame: &FrameOfDiscernment, mass: f64) -> String {
    MassFunction::simple_negative(frame.clone(), BTreeSet::from([0]), mass)
        .expect("simple_negative")
        .masses_to_json()
        .to_string()
}

async fn seed_evidence(pool: &PgPool, owner: Uuid, visibility: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO share_spike.evidence (id, owner_group_id, visibility) VALUES ($1, $2, $3)",
    )
    .bind(id)
    .bind(owner)
    .bind(visibility)
    .execute(pool)
    .await
    .expect("evidence");
    id
}

async fn seed_bba(pool: &PgPool, owner: Uuid, claim: Uuid, evidence: Uuid, masses: &str) {
    sqlx::query(
        "INSERT INTO share_spike.bbas (id, claim_id, evidence_id, masses, owner_group_id) \
         VALUES (gen_random_uuid(), $1, $2, $3::jsonb, $4)",
    )
    .bind(claim)
    .bind(evidence)
    .bind(masses)
    .bind(owner)
    .execute(pool)
    .await
    .expect("bba");
}

async fn seed_edge(pool: &PgPool, owner: Uuid, source: Uuid, target: Uuid, strength: f64) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO share_spike.edges (id, source_id, target_id, strength, owner_group_id) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id)
    .bind(source)
    .bind(target)
    .bind(strength)
    .bind(owner)
    .execute(pool)
    .await
    .expect("edge");
    id
}

// ---------------------------------------------------------------------------
// Synthetic vectors
// ---------------------------------------------------------------------------

/// xorshift64*: deterministic, dependency-free.
struct Rng(u64);

impl Rng {
    fn next_f32(&mut self) -> f32 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let x = self.0.wrapping_mul(0x2545_F491_4F6C_DD1D);
        #[allow(clippy::cast_precision_loss)]
        let unit = (x >> 40) as f32 / (1u64 << 24) as f32;
        unit - 0.5
    }

    fn vector(&mut self) -> Vec<f32> {
        (0..DIM).map(|_| self.next_f32()).collect()
    }
}

/// A unit vector at angle `theta` from axis 0, in the plane of axes 0 and
/// `axis`: its cosine distance from axis 0 is exactly `1 - cos(theta)`.
fn at_angle(theta: f32, axis: usize) -> Vec<f32> {
    let mut v = vec![0.0f32; DIM];
    v[0] = theta.cos();
    v[axis] = theta.sin();
    v
}

// ---------------------------------------------------------------------------
// 1. Semantics of the measured reads (small, always run)
// ---------------------------------------------------------------------------

/// A page holds only eligible members of the NAMED live share, each exactly
/// once across keyset pages; a revoked or expired share, and a principal
/// outside the grantee group, read nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_share_page_holds_only_eligible_members_of_the_named_live_share(pool: PgPool) {
    install_prototype(&pool).await;
    for v in Policies::ALL {
        apply_policies(&pool, v).await;
        let p = seed_parties(&pool).await;
        let share = seed_share(&pool, &p, "active", 90).await;
        let other_live = seed_share(&pool, &p, "active", 90).await;
        let revoked = seed_share(&pool, &p, "revoked", 90).await;
        let expired = seed_share(&pool, &p, "active", -1).await;

        let mut expected = BTreeSet::new();
        for _ in 0..7 {
            let c = seed_claim(&pool, p.owner_group, None).await;
            add_member(&pool, share, "claim", c).await;
            expected.insert(c);
        }
        // Members that must not appear: pinned, retired, sealed, public but
        // pinned, another live share's, a revoked share's, an expired share's,
        // and a non-member.
        let pinned = seed_claim(&pool, p.owner_group, None).await;
        add_member(&pool, share, "claim", pinned).await;
        pin(&pool, pinned).await;
        let retired = seed_claim(&pool, p.owner_group, None).await;
        add_member(&pool, share, "claim", retired).await;
        sqlx::query("UPDATE share_spike.claims SET is_current = false WHERE id = $1")
            .bind(retired)
            .execute(&pool)
            .await
            .unwrap();
        let sealed = seed_claim(&pool, p.owner_group, None).await;
        add_member(&pool, share, "claim", sealed).await;
        seal(&pool, sealed).await;
        // Public AND pinned: the public arm of the claims policy admits the row,
        // so only the read's own eligibility check keeps it off the page.
        let public_pinned = seed_claim(&pool, p.owner_group, None).await;
        add_member(&pool, share, "claim", public_pinned).await;
        publish(&pool, public_pinned).await;
        pin(&pool, public_pinned).await;
        let elsewhere = seed_claim(&pool, p.owner_group, None).await;
        add_member(&pool, other_live, "claim", elsewhere).await;
        let in_revoked = seed_claim(&pool, p.owner_group, None).await;
        add_member(&pool, revoked, "claim", in_revoked).await;
        let in_expired = seed_claim(&pool, p.owner_group, None).await;
        add_member(&pool, expired, "claim", in_expired).await;
        seed_claim(&pool, p.owner_group, None).await;

        let mut reader = reader_conn(&pool, p.reader).await;
        let mut seen = Vec::new();
        let mut after = None;
        loop {
            let page = read_page(&mut reader, share, after, 3).await;
            assert!(page.len() <= 3, "a page never exceeds its limit");
            let Some(&last) = page.last() else { break };
            seen.extend(page);
            after = Some(last);
        }
        let seen_set: BTreeSet<Uuid> = seen.iter().copied().collect();
        assert_eq!(seen.len(), seen_set.len(), "no member is paged twice");
        assert_eq!(
            seen_set, expected,
            "{v:?}: exactly the eligible members of the named share"
        );

        // The other live share is readable on its own: the exclusion above is the
        // member probe, not an unreadable row.
        assert_eq!(
            read_page(&mut reader, other_live, None, 100).await,
            vec![elsewhere]
        );
        assert!(read_page(&mut reader, revoked, None, 100).await.is_empty());
        assert!(read_page(&mut reader, expired, None, 100).await.is_empty());

        let mut outsider = reader_conn(&pool, p.outsider).await;
        assert!(
            read_page(&mut outsider, share, None, 100).await.is_empty(),
            "a principal outside the grantee group reads nothing"
        );

        // Revocation takes effect on the next statement.
        sqlx::query("UPDATE share_spike.shares SET state = 'revoked' WHERE id = $1")
            .bind(share)
            .execute(&pool)
            .await
            .unwrap();
        assert!(read_page(&mut reader, share, None, 100).await.is_empty());
    }
}

/// `recall_in_share` is the exact top-k by cosine distance over the share's
/// members, and only theirs: the vectors nearest the query belong to another
/// live share and to non-members, and none of them may rank.
#[sqlx::test(migrations = "../../migrations")]
async fn recall_in_share_is_the_exact_top_k_over_the_named_shares_members(pool: PgPool) {
    install_prototype(&pool).await;
    for v in Policies::ALL {
        apply_policies(&pool, v).await;
        let p = seed_parties(&pool).await;
        let share = seed_share(&pool, &p, "active", 90).await;
        let other_live = seed_share(&pool, &p, "active", 90).await;

        // Members at angles 0.30, 0.35, ... from the query; the decoys sit closer.
        let mut members_by_distance = Vec::new();
        for i in 0..20u16 {
            let theta = 0.30 + 0.05 * f32::from(i);
            let c = seed_claim(
                &pool,
                p.owner_group,
                Some(&at_angle(theta, 1 + usize::from(i))),
            )
            .await;
            add_member(&pool, share, "claim", c).await;
            members_by_distance.push(c);
        }
        for i in 0..10u16 {
            let theta = 0.01 + 0.02 * f32::from(i);
            let axis = 100 + usize::from(i);
            let decoy_shared = seed_claim(&pool, p.owner_group, Some(&at_angle(theta, axis))).await;
            add_member(&pool, other_live, "claim", decoy_shared).await;
            seed_claim(&pool, p.owner_group, Some(&at_angle(theta, axis + 50))).await;
        }
        // The closest members of all, but held: pinned, sealed, and public but
        // pinned (which the claims policy's public arm admits). Ineligible.
        let pinned = seed_claim(&pool, p.owner_group, Some(&at_angle(0.001, 400))).await;
        add_member(&pool, share, "claim", pinned).await;
        pin(&pool, pinned).await;
        let sealed = seed_claim(&pool, p.owner_group, Some(&at_angle(0.002, 401))).await;
        add_member(&pool, share, "claim", sealed).await;
        seal(&pool, sealed).await;
        let public_pinned = seed_claim(&pool, p.owner_group, Some(&at_angle(0.003, 402))).await;
        add_member(&pool, share, "claim", public_pinned).await;
        publish(&pool, public_pinned).await;
        pin(&pool, public_pinned).await;
        sqlx::raw_sql(HNSW_INDEX).execute(&pool).await.unwrap();

        let query = at_angle(0.0, 1);
        let mut reader = reader_conn(&pool, p.reader).await;
        let got = recall(&mut reader, share, &query, 5).await;
        assert_eq!(got, members_by_distance[..5].to_vec(), "{v:?}");

        // k larger than the share returns every eligible member, in order.
        let all = recall(&mut reader, share, &query, 1000).await;
        assert_eq!(all, members_by_distance, "{v:?}");

        let mut outsider = reader_conn(&pool, p.outsider).await;
        assert!(recall(&mut outsider, share, &query, 5).await.is_empty());
    }
}

/// Per-share belief counts only inputs shared in THIS share (or public),
/// treats an edge that closes a cycle as vacuous, and stops at the depth.
///
/// R <- S <- T over member edges, plus R -> S closing a cycle. Each simple
/// support combines as `1 - (1 - a)(1 - b)`:
/// depth 0: R = 0.6; depth 1: S = 0.5, R = 1 - 0.4 * 0.5 = 0.8;
/// depth 2: T = 0.5, S = 0.75, R = 1 - 0.4 * 0.25 = 0.9.
#[sqlx::test(migrations = "../../migrations")]
async fn shared_belief_counts_only_this_shares_inputs_and_breaks_cycles(pool: PgPool) {
    install_prototype(&pool).await;
    for v in Policies::ALL {
        apply_policies(&pool, v).await;
        let frame = binary_frame();
        let p = seed_parties(&pool).await;
        let share = seed_share(&pool, &p, "active", 90).await;
        let other_live = seed_share(&pool, &p, "active", 90).await;
        let o = p.owner_group;

        let r = seed_claim(&pool, o, None).await;
        let s = seed_claim(&pool, o, None).await;
        let t = seed_claim(&pool, o, None).await;
        let u = seed_claim(&pool, o, None).await;
        let outside = seed_claim(&pool, o, None).await;
        for c in [r, s, t, u] {
            add_member(&pool, share, "claim", c).await;
        }

        let shared_ev = seed_evidence(&pool, o, "private").await;
        add_member(&pool, share, "evidence", shared_ev).await;
        let public_ev = seed_evidence(&pool, o, "public").await;
        let unshared_ev = seed_evidence(&pool, o, "private").await;
        let other_share_ev = seed_evidence(&pool, o, "private").await;
        add_member(&pool, other_live, "evidence", other_share_ev).await;

        seed_bba(&pool, o, r, shared_ev, &simple_json(&frame, 0.6)).await;
        seed_bba(&pool, o, s, public_ev, &simple_json(&frame, 0.5)).await;
        seed_bba(&pool, o, t, shared_ev, &simple_json(&frame, 0.5)).await;
        seed_bba(&pool, o, u, shared_ev, &simple_json(&frame, 0.9)).await;
        // Never counted: evidence not shared, and evidence of the reader's OTHER share.
        seed_bba(&pool, o, r, unshared_ev, &negative_json(&frame, 0.9)).await;
        seed_bba(&pool, o, r, other_share_ev, &negative_json(&frame, 0.7)).await;

        for (src, tgt) in [(s, r), (t, s), (r, s)] {
            let e = seed_edge(&pool, o, src, tgt, 1.0).await;
            add_member(&pool, share, "edge", e).await;
        }
        // Never walked: an unshared edge from a member, and a shared edge from a
        // non-member source.
        seed_edge(&pool, o, u, r, 1.0).await;
        let from_outside = seed_edge(&pool, o, outside, r, 1.0).await;
        add_member(&pool, share, "edge", from_outside).await;
        seed_bba(&pool, o, outside, shared_ev, &simple_json(&frame, 0.9)).await;
        // Never walked: a held member (public, so the claims policy admits it,
        // and pinned) feeding R over a shared edge with strong shared support.
        // A held member must fold exactly like a non-member.
        let held = seed_claim(&pool, o, None).await;
        add_member(&pool, share, "claim", held).await;
        publish(&pool, held).await;
        pin(&pool, held).await;
        seed_bba(&pool, o, held, shared_ev, &simple_json(&frame, 0.9)).await;
        let from_held = seed_edge(&pool, o, held, r, 1.0).await;
        add_member(&pool, share, "edge", from_held).await;

        let mut reader = reader_conn(&pool, p.reader).await;
        for (depth, want) in [(0, 0.6), (1, 0.8), (2, 0.9), (8, 0.9)] {
            let got = shared_belief(&mut reader, &frame, share, r, depth).await;
            assert!(
                (got - want).abs() < 1e-9,
                "{v:?} depth {depth}: belief {got}, expected {want}"
            );
        }
        // Asked about directly, the held member answers as a non-member does
        // (nothing), so the answer does not reveal the hold.
        let of_held = shared_belief(&mut reader, &frame, share, held, 8).await;
        let of_outside = shared_belief(&mut reader, &frame, share, outside, 8).await;
        assert!(
            of_held.abs() < 1e-12 && of_outside.abs() < 1e-12,
            "{v:?}: a held member's belief {of_held} must equal a non-member's {of_outside} (0)"
        );

        let mut outsider = reader_conn(&pool, p.outsider).await;
        let none = shared_belief(&mut outsider, &frame, share, r, 8).await;
        assert!(none.abs() < 1e-12, "an outsider folds nothing: {none}");
    }
}

// ---------------------------------------------------------------------------
// 2. The measurement (heavy, on demand)
// ---------------------------------------------------------------------------

struct Stats {
    p50: Duration,
    p95: Duration,
    max: Duration,
}

/// Nearest-rank percentiles.
fn stats(mut samples: Vec<Duration>) -> Stats {
    samples.sort();
    let n = samples.len();
    let rank = |p: usize| samples[(p * n).div_ceil(100).max(1) - 1];
    Stats {
        p50: rank(50),
        p95: rank(95),
        max: samples[n - 1],
    }
}

fn report(name: &str, s: &Stats, gate: Duration) -> bool {
    let pass = s.p95 <= gate;
    println!(
        "SPIKE {name:<40} p50 {:>8.2} ms  p95 {:>8.2} ms  max {:>8.2} ms  gate {:>4} ms  {}",
        s.p50.as_secs_f64() * 1e3,
        s.p95.as_secs_f64() * 1e3,
        s.max.as_secs_f64() * 1e3,
        gate.as_millis(),
        if pass { "PASS" } else { "MISS" }
    );
    pass
}

const MEMBERS: i32 = 10_000;
const BACKGROUND: i32 = 10_000;
const WARMUP: usize = 10;
const SAMPLES: usize = 100;
const LAYERS: usize = 8;
const WIDTH: usize = 16;
const ROOT_BBAS: usize = 200;
const NODE_BBAS: usize = 5;

struct Graph {
    root: Uuid,
}

/// The belief subgraph: a root carrying 200 BBAs (a fifth of them on evidence
/// not in the share), 8 layers of 16 supporting claims with 5 BBAs each (one
/// unshared), each node fed by 3 member edges from the next layer, a back
/// edge per node closing a cycle, and unshared edges plus non-member sources
/// that the walk must skip.
async fn seed_belief_graph(
    pool: &PgPool,
    p: &Parties,
    share: Uuid,
    frame: &FrameOfDiscernment,
) -> Graph {
    let o = p.owner_group;
    let shared_ev = seed_evidence(pool, o, "private").await;
    add_member(pool, share, "evidence", shared_ev).await;
    let public_ev = seed_evidence(pool, o, "public").await;
    let unshared_ev = seed_evidence(pool, o, "private").await;

    let mut layers: Vec<Vec<Uuid>> = Vec::new();
    for l in 0..=LAYERS {
        let width = if l == 0 { 1 } else { WIDTH };
        let ids: Vec<Uuid> = (0..width).map(|_| Uuid::new_v4()).collect();
        layers.push(ids);
    }
    let all: Vec<Uuid> = layers.iter().flatten().copied().collect();
    sqlx::query(
        "INSERT INTO share_spike.claims (id, owner_group_id, content) \
         SELECT id, $2, 'belief node ' || id::text FROM UNNEST($1::uuid[]) id",
    )
    .bind(&all)
    .bind(o)
    .execute(pool)
    .await
    .expect("belief nodes");
    sqlx::query(
        "INSERT INTO share_spike.share_members (share_id, member_kind, member_id) \
         SELECT $1, 'claim', id FROM UNNEST($2::uuid[]) id",
    )
    .bind(share)
    .bind(&all)
    .execute(pool)
    .await
    .expect("belief node members");

    // BBAs.
    let mut rng = Rng(0x5EED_0000_0000_0001);
    let mut b_claim = Vec::new();
    let mut b_ev = Vec::new();
    let mut b_masses = Vec::new();
    let mut push = |claim: Uuid, i: usize, n: usize, rng: &mut Rng| {
        let mass = f64::from(rng.next_f32() + 0.5).mul_add(0.8, 0.05);
        b_claim.push(claim);
        b_ev.push(match (i * 5 / n, i % 2) {
            (4, _) => unshared_ev,
            (_, 0) => shared_ev,
            _ => public_ev,
        });
        b_masses.push(if i % 3 == 2 {
            negative_json(frame, mass * 0.5)
        } else {
            simple_json(frame, mass)
        });
    };
    for i in 0..ROOT_BBAS {
        push(layers[0][0], i, ROOT_BBAS, &mut rng);
    }
    for layer in &layers[1..] {
        for &c in layer {
            for i in 0..NODE_BBAS {
                push(c, i, NODE_BBAS, &mut rng);
            }
        }
    }
    sqlx::query(
        "INSERT INTO share_spike.bbas (id, claim_id, evidence_id, masses, owner_group_id) \
         SELECT gen_random_uuid(), c, e, m::jsonb, $4 \
           FROM UNNEST($1::uuid[], $2::uuid[], $3::text[]) AS t(c, e, m)",
    )
    .bind(&b_claim)
    .bind(&b_ev)
    .bind(&b_masses)
    .bind(o)
    .execute(pool)
    .await
    .expect("belief BBAs");

    // Edges.
    let mut e_src = Vec::new();
    let mut e_tgt = Vec::new();
    let mut e_shared = Vec::new();
    for l in 0..LAYERS {
        for (j, &tgt) in layers[l].iter().enumerate() {
            let feeders: Vec<usize> = if l == 0 {
                (0..WIDTH).collect()
            } else {
                (0..3).map(|k| (j * 5 + k * 7) % WIDTH).collect()
            };
            for f in feeders {
                e_src.push(layers[l + 1][f]);
                e_tgt.push(tgt);
                e_shared.push(true);
            }
            // One unshared edge into every node.
            e_src.push(layers[l + 1][(j + 1) % WIDTH]);
            e_tgt.push(tgt);
            e_shared.push(false);
            if l > 0 {
                // A back edge closing a cycle.
                e_src.push(tgt);
                e_tgt.push(layers[l + 1][j]);
                e_shared.push(true);
            }
        }
    }
    let e_ids: Vec<Uuid> = e_src.iter().map(|_| Uuid::new_v4()).collect();
    let e_strength: Vec<f64> = e_src.iter().map(|_| 0.9).collect();
    sqlx::query(
        "INSERT INTO share_spike.edges (id, source_id, target_id, strength, owner_group_id) \
         SELECT i, s, t, w, $5 FROM UNNEST($1::uuid[], $2::uuid[], $3::uuid[], $4::float8[]) AS x(i, s, t, w)",
    )
    .bind(&e_ids)
    .bind(&e_src)
    .bind(&e_tgt)
    .bind(&e_strength)
    .bind(o)
    .execute(pool)
    .await
    .expect("belief edges");
    let shared_ids: Vec<Uuid> = e_ids
        .iter()
        .zip(&e_shared)
        .filter_map(|(id, s)| s.then_some(*id))
        .collect();
    sqlx::query(
        "INSERT INTO share_spike.share_members (share_id, member_kind, member_id) \
         SELECT $1, 'edge', id FROM UNNEST($2::uuid[]) id",
    )
    .bind(share)
    .bind(&shared_ids)
    .execute(pool)
    .await
    .expect("belief edge members");

    // Non-member sources with SHARED edges into layer 1: the walk must skip them.
    for &tgt in &layers[1] {
        let outside = seed_claim(pool, o, None).await;
        let e = seed_edge(pool, o, outside, tgt, 0.9).await;
        add_member(pool, share, "edge", e).await;
    }
    Graph { root: layers[0][0] }
}

async fn explain(conn: &mut PgConnection, body: &str, share: Uuid, q: &[f32]) -> String {
    let sql = format!("EXPLAIN {body}");
    let rows: Vec<String> = sqlx::query_scalar(&sql)
        .bind(share)
        .bind(q.to_vec())
        .bind(10i32)
        .fetch_all(conn)
        .await
        .expect("EXPLAIN");
    rows.join("\n")
}

async fn explain_analyze(conn: &mut PgConnection, body: &str, share: Uuid, q: &[f32]) -> String {
    let sql = format!("EXPLAIN (ANALYZE, BUFFERS) {body}");
    let rows: Vec<String> = sqlx::query_scalar(&sql)
        .bind(share)
        .bind(q.to_vec())
        .bind(20i32)
        .fetch_all(conn)
        .await
        .expect("EXPLAIN ANALYZE");
    rows.join("\n")
}

/// The spike's measurement. Heavy and on demand: see the module docs.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "latency spike: runs in scale-advisory.yml; run with --ignored --nocapture"]
async fn share_read_p95s_against_the_gates_as_designed_and_remedied(pool: PgPool) {
    let frame = binary_frame();
    install_prototype(&pool).await;
    let p = seed_parties(&pool).await;
    let share = seed_share(&pool, &p, "active", 90).await;
    // The reader holds a second live share too, so every liveness set has
    // more than one row.
    let other_live = seed_share(&pool, &p, "active", 90).await;
    // A second measured share of half the size, for the scaling slope.
    let half_share = seed_share(&pool, &p, "active", 90).await;

    let t0 = Instant::now();
    // Server-side generation: the correlated sub-select draws a fresh vector
    // per row. Properties and content give the rows a realistic width.
    sqlx::query(
        "INSERT INTO share_spike.claims (id, owner_group_id, content, properties, embedding) \
         SELECT gen_random_uuid(), $1, repeat(md5(g::text), 8), \
                jsonb_build_object('seq', g, 'labels', jsonb_build_array('spike', 'n' || (g % 17))), \
                ARRAY(SELECT (random() - 0.5)::real FROM generate_series(1, 1536) WHERE g > 0)::public.vector \
           FROM generate_series(1, $2) g",
    )
    .bind(p.owner_group)
    .bind(MEMBERS + BACKGROUND)
    .execute(&pool)
    .await
    .expect("claims with embeddings");
    sqlx::query(
        "INSERT INTO share_spike.share_members (share_id, member_kind, member_id) \
         SELECT $1, 'claim', id FROM share_spike.claims WHERE (properties->>'seq')::int <= $2",
    )
    .bind(share)
    .bind(MEMBERS)
    .execute(&pool)
    .await
    .expect("10k members");
    sqlx::query(
        "INSERT INTO share_spike.share_members (share_id, member_kind, member_id) \
         SELECT $1, 'claim', id FROM share_spike.claims WHERE (properties->>'seq')::int > $2 \
            AND (properties->>'seq')::int <= $2 + 500",
    )
    .bind(other_live)
    .bind(MEMBERS)
    .execute(&pool)
    .await
    .expect("other share's members");
    sqlx::query(
        "INSERT INTO share_spike.share_members (share_id, member_kind, member_id) \
         SELECT $1, 'claim', id FROM share_spike.claims \
          WHERE (properties->>'seq')::int % 2 = 0 AND (properties->>'seq')::int <= $2",
    )
    .bind(half_share)
    .bind(MEMBERS)
    .execute(&pool)
    .await
    .expect("5k share's members");
    // 1% pinned, 1% retired: the eligibility guard has work to do.
    sqlx::query(
        "INSERT INTO share_spike.pins (claim_id) SELECT id FROM share_spike.claims \
          WHERE (properties->>'seq')::int % 100 = 7",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE share_spike.claims SET is_current = false WHERE (properties->>'seq')::int % 100 = 13",
    )
    .execute(&pool)
    .await
    .unwrap();
    let graph = seed_belief_graph(&pool, &p, share, &frame).await;
    println!(
        "SPIKE seed claims+members+graph: {:.1} s",
        t0.elapsed().as_secs_f64()
    );

    let t1 = Instant::now();
    let mut admin = pool.acquire().await.unwrap();
    // Serial build in backend memory: a parallel build sizes a shared-memory
    // segment by maintenance_work_mem, which a CI container's /dev/shm refuses.
    admin
        .execute("SET maintenance_work_mem = '256MB'; SET max_parallel_maintenance_workers = 0")
        .await
        .unwrap();
    admin.execute(HNSW_INDEX).await.expect("HNSW build");
    drop(admin);
    sqlx::raw_sql("ANALYZE share_spike.claims, share_spike.share_members, share_spike.edges, share_spike.bbas, share_spike.evidence")
        .execute(&pool)
        .await
        .unwrap();
    println!(
        "SPIKE HNSW build + ANALYZE: {:.1} s",
        t1.elapsed().as_secs_f64()
    );

    let toasted: bool = sqlx::query_scalar(
        "SELECT pg_relation_size(reltoastrelid) > 0 FROM pg_class WHERE oid = 'share_spike.claims'::regclass",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        toasted,
        "the 1536-d vectors are stored out of line, as in production"
    );
    let distinct: i64 = sqlx::query_scalar(
        "SELECT count(DISTINCT (embedding::real[])[1]) FROM share_spike.claims WHERE embedding IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        distinct > i64::from(MEMBERS),
        "each row draws its own vector (the sub-select is correlated), got {distinct} distinct"
    );

    let mut reader = reader_conn(&pool, p.reader).await;
    let mut rng = Rng(0x5EED_0000_0000_0002);
    let queries: Vec<Vec<f32>> = (0..WARMUP + SAMPLES).map(|_| rng.vector()).collect();
    let versions: (String, String) = sqlx::query_as(
        "SELECT current_setting('server_version'), \
                (SELECT extversion FROM pg_extension WHERE extname = 'vector')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    println!("SPIKE postgres {} pgvector {}", versions.0, versions.1);

    // The recall plan is an exact scan: no vector index serves it.
    let designed_recall = body(RECALL_BODY, Policies::AsDesigned);
    let plan = explain(&mut reader, &designed_recall, share, &queries[0]).await;
    assert!(
        !plan.contains("claims_embedding_hnsw"),
        "recall_in_share must be an exact scan, got:\n{plan}"
    );
    let naive_body = body(RECALL_NAIVE_BODY, Policies::AsDesigned);
    let naive = explain(&mut reader, &naive_body, share, &queries[0]).await;
    let naive_uses_index = naive.contains("claims_embedding_hnsw");
    println!("SPIKE naive ORDER BY <=> form uses the global HNSW index: {naive_uses_index}");
    if naive_uses_index {
        let exact = recall(&mut reader, share, &queries[0], 10).await;
        let naive_sql = format!("SELECT id FROM ({naive_body}) n");
        let naive_ids: Vec<Uuid> = sqlx::query_scalar(&naive_sql)
            .bind(share)
            .bind(queries[0].clone())
            .bind(10i32)
            .fetch_all(&mut reader)
            .await
            .expect("naive recall");
        let overlap = naive_ids.iter().filter(|i| exact.contains(i)).count();
        println!(
            "SPIKE naive form returned {} rows, {overlap} of the exact top 10",
            naive_ids.len()
        );
    }

    let keys: Vec<Uuid> = sqlx::query_scalar(
        "SELECT member_id FROM share_spike.share_members WHERE share_id = $1 AND member_kind = 'claim' \
          ORDER BY member_id LIMIT 9000",
    )
    .bind(share)
    .fetch_all(&pool)
    .await
    .unwrap();

    let mut verdicts = Vec::new();
    for v in Policies::ALL {
        apply_policies(&pool, v).await;
        let shares = (share, half_share);
        let verdict = measure(&mut reader, v, shares, &queries, &keys, &frame, graph.root).await;
        verdicts.push(verdict);
    }
    // The floor, measured last on a warm cache: the last shape's (HeldSet's)
    // recall function called by the table owner, so row security is bypassed
    // and only the read's own (cheap, set-based) eligibility guard remains.
    // This is the cost of reading 10k members, detoasting their vectors and
    // scoring them.
    let mut owner = pool.connect_options().connect().await.unwrap();
    sqlx::query("SELECT set_config('epigraph.principal_id', $1, false)")
        .bind(p.reader.to_string())
        .execute(&mut owner)
        .await
        .unwrap();
    let mut samples = Vec::new();
    for (i, q) in queries.iter().take(WARMUP + 30).enumerate() {
        let t = Instant::now();
        let got = recall(&mut owner, share, q, 20).await;
        let dt = t.elapsed();
        assert_eq!(got.len(), 20);
        if i >= WARMUP {
            samples.push(dt);
        }
    }
    report(
        "floor: recall 10k, HeldSet read, no row security",
        &stats(samples),
        RECALL_GATE,
    );
    let floor_body = body(RECALL_BODY, Policies::HeldSet);
    let plan = explain_analyze(&mut owner, &floor_body, share, &queries[1]).await;
    for line in plan.lines() {
        println!("SPIKE plan floor | {line}");
    }

    // The timing verdicts are printed, never asserted: they depend on the
    // machine (this test runs on a shared CI runner in scale-advisory.yml),
    // and the plan-shape and result-size assertions above are what can fail
    // for a reason in the code.
    let verdict = |ok: bool| if ok { "PASS" } else { "MISS" };
    for (v, d) in Policies::ALL.iter().zip(&verdicts) {
        println!(
            "SPIKE verdict {v:?}: recall {} page {} belief {}",
            verdict(d.recall),
            verdict(d.page),
            verdict(d.belief)
        );
    }
}

#[derive(Clone, Copy)]
struct Verdict {
    recall: bool,
    page: bool,
    belief: bool,
}

async fn measure(
    reader: &mut PgConnection,
    v: Policies,
    (share, half_share): (Uuid, Uuid),
    queries: &[Vec<f32>],
    keys: &[Uuid],
    frame: &FrameOfDiscernment,
    root: Uuid,
) -> Verdict {
    println!("SPIKE ---- policies {v:?}");
    let plan = explain_analyze(reader, &body(RECALL_BODY, v), share, &queries[1]).await;
    for line in plan.lines() {
        println!("SPIKE plan {v:?} | {line}");
    }
    assert!(
        !plan.contains("claims_embedding_hnsw"),
        "{v:?}: recall_in_share must be an exact scan, got:\n{plan}"
    );

    // (1) recall_in_share, exact over 10k members, and over 5k for the slope.
    let mut samples = Vec::new();
    for (i, q) in queries.iter().enumerate() {
        let t = Instant::now();
        let got = recall(reader, share, q, 20).await;
        let dt = t.elapsed();
        assert_eq!(got.len(), 20);
        if i >= WARMUP {
            samples.push(dt);
        }
    }
    let recall_ok = report(
        &format!("{v:?}: recall 10k, k=20"),
        &stats(samples),
        RECALL_GATE,
    );
    let mut samples = Vec::new();
    for (i, q) in queries.iter().take(WARMUP + 30).enumerate() {
        let t = Instant::now();
        let got = recall(reader, half_share, q, 20).await;
        let dt = t.elapsed();
        assert_eq!(got.len(), 20);
        if i >= WARMUP {
            samples.push(dt);
        }
    }
    report(
        &format!("{v:?}: recall 5k, k=20"),
        &stats(samples),
        RECALL_GATE,
    );

    // (2) read_share page of 100: first pages and pages after random keys.
    let mut samples = Vec::new();
    for i in 0..WARMUP + SAMPLES {
        let after = (i % 4 != 0).then(|| keys[(i * 7919) % keys.len()]);
        let t = Instant::now();
        let page = read_page(reader, share, after, 100).await;
        let dt = t.elapsed();
        assert!(
            page.len() >= 90,
            "a page of ~100 eligible members, got {}",
            page.len()
        );
        if i >= WARMUP {
            samples.push(dt);
        }
    }
    let page_ok = report(
        &format!("{v:?}: read_share page 100"),
        &stats(samples),
        PAGE_GATE,
    );

    // (3) per-share belief at depths 1, 4, 8: fold inputs + evaluation.
    let mut belief_ok = true;
    for depth in [1, 4, 8] {
        let mut samples = Vec::new();
        let mut value = 0.0;
        for i in 0..WARMUP + SAMPLES {
            let t = Instant::now();
            value = shared_belief(reader, frame, share, root, depth).await;
            let dt = t.elapsed();
            if i >= WARMUP {
                samples.push(dt);
            }
        }
        let inputs = fetch_fold_inputs(reader, frame, share, root, depth).await;
        let n_bbas: usize = inputs.bbas.values().map(Vec::len).sum();
        let n_edges: usize = inputs.edges.values().map(Vec::len).sum();
        println!(
            "SPIKE {v:?}: belief depth {depth}: {n_bbas} BBAs, {n_edges} edges folded, belief {value:.4}"
        );
        belief_ok &= report(
            &format!("{v:?}: belief depth {depth}"),
            &stats(samples),
            BELIEF_GATE,
        );
    }
    Verdict {
        recall: recall_ok,
        page: page_ok,
        belief: belief_ok,
    }
}
