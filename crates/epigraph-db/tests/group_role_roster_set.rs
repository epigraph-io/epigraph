//! Migration 468: `epigraph_group_role_roster(group, at)` derives a group's
//! members as ONE set, and its answer is exactly what
//! `epigraph_role_derived_memberships(agent, at)`, asked about every candidate
//! in turn (165's body), answers.
//!
//! The attached-agents rule is stated twice from 468 on: per agent in the
//! derivation, as a set in the roster. What keeps the two from drifting:
//!
//! * [`the_roster_of_a_named_team_is_the_rows_expected`]: a hand-written team
//!   (expired, ended and future assignments, revoked and suspended humans,
//!   live, retired and inactive links, client allowances, two roles on one
//!   group, attachments, copies, detaches, a revert) against rows written down
//!   by hand, at three instants, and against the derivation;
//! * [`the_roster_equals_the_derivation_on_generated_teams`] compares them
//!   on generated teams at every boundary instant, row for row;
//! * [`the_derivation_is_the_one_the_roster_states`]: the derivation's body is
//!   the one 468 was written against.
//!
//! [`the_roster_never_asks_agent_by_agent`] pins the cost by counting function
//! calls, not time. The last two tests pin 468's guards and its undo.
//!
//! The fixtures are written with triggers and foreign keys off for the seeding
//! transaction, because the rows need dates in the past that the guards refuse
//! to write. `group_role_membership.rs` covers the same rule through the verbs.

#[path = "support/migration_lock.rs"]
mod migration_lock;
use migration_lock::release_migration_lock;

use sqlx::migrate::Migrator;
use sqlx::PgPool;
use std::borrow::Cow;
use std::collections::BTreeSet;
use uuid::Uuid;

static MIGRATOR: Migrator = sqlx::migrate!("../../migrations");

const ROSTER: &str = "public.epigraph_group_role_roster(uuid, timestamptz)";
const DERIVATION: &str = "public.epigraph_role_derived_memberships(uuid, timestamptz)";
const UNDO: &str = include_str!("../../../docs/runbooks/468-undo.sql");

/// 459's derivation, the rule 468's body states as a set.
const DERIVATION_MD5: &str = "c4371803ed4d3b21184f899ca4800118";
/// 165's roster body.
const PRIOR_ROSTER_MD5: &str = "0888bf7d36bda2e4f49463e6b6de271d";

const LEADS: &str = "role:roster-leads";
const CREW: &str = "role:roster-crew";

/// 165's query: the same candidates, each asked about through the derivation
/// (`$from`, a `d (role, group_id)` per candidate `c`). `$1` is the group, `$2`
/// the instant.
macro_rules! one_by_one {
    ($from:literal) => {
        concat!(
            "WITH holders AS (
        SELECT DISTINCT ra.holder_person_id AS h
          FROM public.role_assignments ra
          JOIN public.group_role_bindings b ON b.role = ra.role AND b.group_id = $1
         WHERE ra.holder_person_id IS NOT NULL
    ), candidates AS (
        SELECT hs.h AS agent, hs.h AS holder FROM holders hs
        UNION
        SELECT l.agent_id, l.operator_id
          FROM public.operator_links l JOIN holders hs ON hs.h = l.operator_id
        UNION
        SELECT r.agent_id, r.operator_id
          FROM public.author_binding_clients r JOIN holders hs ON hs.h = r.operator_id
    )
    SELECT DISTINCT c.agent, d.role, c.holder FROM candidates c ",
            $from,
            " WHERE d.group_id = $1 ORDER BY 1, 2, 3"
        )
    };
}
const ONE_BY_ONE: &str = one_by_one!(
    "CROSS JOIN LATERAL public.epigraph_role_derived_memberships(c.agent, $2::timestamptz) d"
);
/// The same over answers already asked for, in a temporary table.
const FROM_ANSWERS: &str =
    one_by_one!("JOIN pg_temp.answers d ON d.agent = c.agent AND d.at = $2::timestamptz");

/// The roster as its callers read it: no `ORDER BY` of their own.
const AS_ONE_SET: &str = "SELECT out_agent_id, out_role, out_holder \
                            FROM public.epigraph_group_role_roster($1, $2::timestamptz)";

type Row = (Uuid, String, Uuid);

async fn rows(conn: &mut sqlx::PgConnection, sql: &str, group: Uuid, at: &str) -> Vec<Row> {
    sqlx::query_as(sql)
        .bind(group)
        .bind(at)
        .fetch_all(conn)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
}

/// Seeds rows at hours relative to `base` (a whole hour, so an instant can
/// fall exactly on a boundary), in one transaction with triggers and foreign
/// keys off.
struct Seed {
    tx: sqlx::Transaction<'static, sqlx::Postgres>,
    base: String,
}

impl Seed {
    async fn begin(pool: &PgPool) -> Self {
        let mut tx = pool.begin().await.expect("begin");
        sqlx::query("SET LOCAL session_replication_role = replica")
            .execute(&mut *tx)
            .await
            .expect("triggers and foreign keys off for the seed");
        let base = sqlx::query_scalar("SELECT date_trunc('hour', now())::text")
            .fetch_one(&mut *tx)
            .await
            .expect("base");
        Self { tx, base }
    }

    /// Run `sql` with `#n` standing for `ids[n]`, `@n` for the instant
    /// `hours[n]` after the base and `%n` for `text[n]`, all counted from 1; an
    /// absent id or hour is null. Every value is the test's own.
    async fn run(&mut self, sql: &str, ids: &[Option<Uuid>], hours: &[Option<i32>], text: &[&str]) {
        let mut sql = sql.to_string();
        for (n, id) in (1..).zip(ids) {
            let id = id.map_or("NULL::uuid".into(), |id| format!("'{id}'::uuid"));
            sql = sql.replace(&format!("#{n}"), &id);
        }
        for (n, hour) in (1..).zip(hours) {
            let at = hour.map_or("NULL::timestamptz".into(), |h| {
                format!("('{}'::timestamptz + interval '{h} hours')", self.base)
            });
            sql = sql.replace(&format!("@{n}"), &at);
        }
        for (n, t) in (1..).zip(text) {
            sql = sql.replace(&format!("%{n}"), &format!("'{t}'::text"));
        }
        sqlx::raw_sql(&sql)
            .execute(&mut *self.tx)
            .await
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
    }

    async fn role(&mut self, key: &str) {
        self.run(
            "INSERT INTO public.platform_roles (key, elevates, reads_audit, role_node_id, \
                                                description, created_at) \
             SELECT %1, false, false, #1, 'roster test', @1",
            &[Some(Uuid::new_v4())],
            &[Some(-20)],
            &[key],
        )
        .await;
    }

    async fn group(&mut self) -> Uuid {
        let id = Uuid::new_v4();
        self.run(
            "INSERT INTO public.groups (id, did_key, public_key, kind, display_name, created_at) \
             SELECT #1, 'did:key:roster-' || #1, uuid_send(#1) || uuid_send(#1), 'team', \
                    'roster test', @1",
            &[Some(id)],
            &[Some(-20)],
            &[],
        )
        .await;
        id
    }

    /// `mode`: `holder`, `registered` or `attached`.
    async fn bind(
        &mut self,
        group: Uuid,
        role: &str,
        member: &str,
        mode: &str,
        from: i32,
        to: Option<i32>,
    ) {
        self.run(
            "INSERT INTO public.group_role_bindings (group_id, role, member_role, include_agents, \
                    attached_agents, reason, created_at, revoked_at, revoked_by, revoked_reason) \
             SELECT #1, %1, %2, %3 = 'registered', %3 = 'attached', 'roster test', @1, @2, \
                    CASE WHEN @2 IS NOT NULL THEN 'test' END, \
                    CASE WHEN @2 IS NOT NULL THEN 'test' END",
            &[Some(group)],
            &[Some(from), to],
            &[role, member, mode],
        )
        .await;
    }

    /// A registered human with a personal group. `state`: `live`, `revoked`
    /// (its registry row) or `suspended` (its client).
    async fn human(&mut self, state: &str) -> Uuid {
        let id = Uuid::new_v4();
        let client = Uuid::new_v4();
        self.run(
            "WITH c AS ( \
                 INSERT INTO public.oauth_clients (id, client_id, client_name, client_type, \
                                                   allowed_scopes, status, agent_id) \
                 SELECT #2, 'roster-human-' || #1, 'roster test', 'human', \
                        ARRAY['claims:write'], \
                        CASE WHEN %1 = 'suspended' THEN 'suspended' ELSE 'active' END, #1), \
             g AS (INSERT INTO public.groups (id, did_key, public_key, kind, display_name, \
                                              created_by_agent_id) \
                   SELECT #1, 'did:epigraph:personal:' || #1, ''::bytea, 'personal', \
                          'roster test', #1), \
             m AS (INSERT INTO public.group_memberships (group_id, agent_id, wrapped_key_share, \
                                                         epoch, role) \
                   SELECT #1, #1, ''::bytea, 0, 'admin') \
             INSERT INTO public.human_operators (agent_id, client_id, reason, revoked_at, \
                                                 revoked_by, revoked_reason) \
             SELECT #1, #2, 'roster test', \
                    CASE WHEN %1 = 'revoked' THEN now() END, \
                    CASE WHEN %1 = 'revoked' THEN 'test' END, \
                    CASE WHEN %1 = 'revoked' THEN 'test' END",
            &[Some(id), Some(client)],
            &[],
            &[state],
        )
        .await;
        id
    }

    async fn assign(
        &mut self,
        holder: Uuid,
        role: &str,
        from: i32,
        to: Option<i32>,
        ended: Option<i32>,
    ) {
        self.run(
            "INSERT INTO public.role_assignments (role, holder_person_id, valid_from, valid_to, \
                    reason, created_at, revoked_at, revoked_by, revoked_reason) \
             SELECT %1, #1, @1, @2, 'roster test', @1, @3, \
                    CASE WHEN @3 IS NOT NULL THEN 'test' END, \
                    CASE WHEN @3 IS NOT NULL THEN 'test' END",
            &[Some(holder)],
            &[Some(from), to, ended],
            &[role],
        )
        .await;
    }

    /// Link `agent` to `operator`. `state`: `live`, `retired`, or `inactive`
    /// (a live link whose acting row in the operator's group is revoked).
    async fn link(&mut self, agent: Uuid, operator: Uuid, state: &str) {
        self.run(
            "WITH m AS ( \
                 INSERT INTO public.group_memberships (group_id, agent_id, wrapped_key_share, \
                                                       epoch, role, revoked_at) \
                 SELECT #2, #1, ''::bytea, 0, 'writer', \
                        CASE WHEN %1 = 'inactive' THEN now() END) \
             INSERT INTO public.operator_links (agent_id, operator_id, operator_group_id, retired) \
             SELECT #1, #2, #2, %1 = 'retired'",
            &[Some(agent), Some(operator)],
            &[],
            &[state],
        )
        .await;
    }

    /// Bind `agent` to `operator` by a client allowance. `state`: `live`,
    /// `revoked` (the allowance) or `suspended` (the agent's client).
    async fn allow(&mut self, agent: Uuid, operator: Uuid, state: &str) {
        self.run(
            "WITH c AS ( \
                 INSERT INTO public.oauth_clients (id, client_id, client_name, client_type, \
                        allowed_scopes, status, agent_id, legal_entity_name, legal_contact_email) \
                 SELECT #3, 'roster-service-' || #3, 'roster test', 'service', \
                        ARRAY['claims:write'], \
                        CASE WHEN %1 = 'suspended' THEN 'suspended' ELSE 'active' END, #1, \
                        'Fixture Org', 'fixture@example.invalid') \
             INSERT INTO public.author_binding_clients (client_id, agent_id, operator_id, reason, \
                                                        revoked_at, revoked_by, revoked_reason) \
             SELECT #3, #1, #2, 'roster test', \
                    CASE WHEN %1 = 'revoked' THEN now() END, \
                    CASE WHEN %1 = 'revoked' THEN 'test' END, \
                    CASE WHEN %1 = 'revoked' THEN 'test' END",
            &[Some(agent), Some(operator), Some(Uuid::new_v4())],
            &[],
            &[state],
        )
        .await;
    }

    /// An attachment recorded at `created`, its window from `from` to `to`,
    /// detached at `detached`; a copy when `source` names another row.
    async fn attach(
        &mut self,
        agent: Uuid,
        role: &str,
        source: Option<Uuid>,
        [created, from, to, detached]: [Option<i32>; 4],
    ) -> Uuid {
        let id = Uuid::new_v4();
        self.run(
            "INSERT INTO public.role_agents (id, role, agent_id, inherited_from, created_at, \
                    valid_from, valid_to, detached_at, detached_by, detach_reason, reason) \
             SELECT #1, %1, #2, #3, @1, @2, @3, @4, CASE WHEN @4 IS NOT NULL THEN 'test' END, \
                    CASE WHEN @4 IS NOT NULL THEN 'test' END, 'roster test'",
            &[Some(id), Some(agent), source],
            &[created, from, to, detached],
            &[role],
        )
        .await;
        id
    }

    async fn runs_in(&mut self, agent: Uuid, context: &str) {
        self.run(
            "INSERT INTO public.agent_prompt_snapshots (agent_id, context_key, model, \
                                                        prompt_hash, in_prompt, parts_key) \
             SELECT #1, %1, 'test-model', repeat('0', 64), '{}'::jsonb, \
                    uuid_send(#1) || uuid_send(#1)",
            &[Some(agent)],
            &[],
            &[context],
        )
        .await;
    }

    async fn succeeds(&mut self, child: Uuid, parent: Uuid, attested: i32) {
        self.run(
            "INSERT INTO public.agent_succession (child_agent_id, parent_agent_id, group_folder, \
                                                  snapshot_id, attested_at) \
             SELECT #1, #2, 'roster', #3, @1 ON CONFLICT DO NOTHING",
            &[Some(child), Some(parent), Some(Uuid::new_v4())],
            &[Some(attested)],
            &[],
        )
        .await;
    }

    async fn commit(self) -> String {
        self.tx.commit().await.expect("commit the seed");
        self.base
    }
}

/// The instant `hours` after the seed's base.
async fn at_hour(conn: &mut sqlx::PgConnection, base: &str, hours: i32) -> String {
    sqlx::query_scalar("SELECT ($1::timestamptz + make_interval(hours => $2))::text")
        .bind(base)
        .bind(hours)
        .fetch_one(conn)
        .await
        .expect("an instant")
}

/// One transaction whose `now()` and snapshot both queries share.
async fn frozen(pool: &PgPool) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await
        .expect("one snapshot");
    tx
}

const ALWAYS: [Option<i32>; 4] = [Some(-10), Some(-10), None, None];

/// A team with two roles: LEADS admits the holder's registered agents as
/// writers, CREW the holder and its attached agents as readers. Every row is
/// written down by hand, at three instants, and the roster gives exactly
/// those, in (agent, role, holder) order.
#[sqlx::test(migrations = "../../migrations")]
async fn the_roster_of_a_named_team_is_the_rows_expected(pool: PgPool) {
    let mut s = Seed::begin(&pool).await;
    s.role(LEADS).await;
    s.role(CREW).await;
    let group = s.group().await;
    s.bind(group, LEADS, "writer", "registered", -10, None)
        .await;
    s.bind(group, CREW, "reader", "attached", -10, None).await;

    // The humans. `lead` holds both roles throughout.
    let lead = s.human("live").await;
    s.assign(lead, LEADS, -10, None, None).await;
    s.assign(lead, CREW, -10, None, None).await;
    let past = s.human("live").await; // expired
    s.assign(past, LEADS, -10, Some(-2), None).await;
    let ended = s.human("live").await; // ended early
    s.assign(ended, LEADS, -10, None, Some(-2)).await;
    let later = s.human("live").await; // not begun
    s.assign(later, LEADS, 2, None, None).await;
    let gone = s.human("revoked").await;
    s.assign(gone, LEADS, -10, None, None).await;
    let paused = s.human("suspended").await;
    s.assign(paused, LEADS, -10, None, None).await;

    // Agents registered to them.
    let id = Uuid::new_v4;
    let (linked, linked_past, linked_paused) = (id(), id(), id());
    let (retired, inactive) = (id(), id());
    s.link(linked, lead, "live").await;
    s.link(linked_past, past, "live").await;
    s.link(linked_paused, paused, "live").await;
    s.link(retired, lead, "retired").await;
    s.link(inactive, lead, "inactive").await;
    let (allowed, allow_revoked, allow_suspended) = (id(), id(), id());
    s.allow(allowed, lead, "live").await;
    s.allow(allow_revoked, lead, "revoked").await;
    s.allow(allow_suspended, lead, "suspended").await;
    // Its live link names `lead`; an old allowance names `past`, a holder
    // too, so the roster lists it under both.
    let both = id();
    s.link(both, lead, "live").await;
    s.allow(both, past, "revoked").await;

    // Attachments to CREW, all linked to `lead`.
    let (named, detached, not_yet) = (id(), id(), id());
    let (copy, elsewhere, two_contexts, below, reverted) = (id(), id(), id(), id(), id());
    let (dropped, joined) = (id(), id());
    let (early, middle, tail) = (id(), id(), id());
    let crew = [
        named,
        detached,
        not_yet,
        copy,
        elsewhere,
        two_contexts,
        below,
        reverted,
        dropped,
        joined,
        early,
        middle,
        tail,
    ];
    for a in crew {
        s.link(a, lead, "live").await;
        let context = if a == elsewhere { "other" } else { "job" };
        s.runs_in(a, context).await;
    }
    s.runs_in(two_contexts, "other").await;
    let named_row = s.attach(named, CREW, None, ALWAYS).await;
    let detached_row = s
        .attach(detached, CREW, None, [Some(-10), Some(-10), None, Some(-1)])
        .await;
    s.attach(not_yet, CREW, None, [Some(-10), Some(1), None, None])
        .await;
    for a in [copy, elsewhere, two_contexts, reverted] {
        s.attach(a, CREW, Some(named_row), ALWAYS).await;
    }
    s.attach(below, CREW, Some(detached_row), ALWAYS).await;
    // Its copy hangs from a live row, but it descends from a detached agent.
    s.succeeds(reverted, detached, -9).await;
    // Records dated after `now()`, as another session's commit can be: at the
    // present they count, at an earlier instant they do not. `dropped` holds a
    // live copy and a row whose detach is one; `joined` holds a live copy and a
    // succession from a detached agent that is one.
    s.attach(dropped, CREW, Some(named_row), ALWAYS).await;
    s.attach(dropped, CREW, None, [Some(-10), Some(-10), None, Some(1)])
        .await;
    s.attach(joined, CREW, Some(named_row), ALWAYS).await;
    s.succeeds(joined, detached, 1).await;
    // `tail` descends from the detached `early` through `middle`, whose own row
    // made by name shields it, but only from when that row was recorded.
    s.attach(early, CREW, None, [Some(-10), Some(-10), None, Some(-5)])
        .await;
    s.succeeds(middle, early, -9).await;
    s.attach(middle, CREW, None, [Some(-1), Some(-10), None, None])
        .await;
    s.attach(tail, CREW, Some(named_row), ALWAYS).await;
    s.succeeds(tail, middle, -9).await;
    let base = s.commit().await;

    let on = |agents: &[Uuid], role: &str, holder: Uuid| -> Vec<Row> {
        agents
            .iter()
            .map(|a| (*a, role.to_string(), holder))
            .collect()
    };
    // Every live-linked or allowed agent of `lead` writes through LEADS.
    let mut always = on(&[lead, linked, allowed, both], "writer", lead);
    always.extend(on(&crew, "writer", lead));
    always.extend(on(&[both], "writer", past));
    always.extend(on(&[lead, named, copy], "reader", lead));

    let mut now_rows = always.clone();
    now_rows.extend(on(&[middle, tail], "reader", lead));
    let mut before = always;
    before.extend(on(&[past, linked_past], "writer", past));
    before.extend(on(
        &[detached, below, reverted, dropped, joined],
        "reader",
        lead,
    ));
    let mut after = now_rows.clone();
    after.extend(on(&[later], "writer", later));
    after.extend(on(&[not_yet], "reader", lead));

    let mut tx = frozen(&pool).await;
    let now: String = sqlx::query_scalar("SELECT now()::text")
        .fetch_one(&mut *tx)
        .await
        .expect("now");
    for (what, at, mut expected) in [
        ("now", now, now_rows),
        ("three hours ago", at_hour(&mut tx, &base, -3).await, before),
        ("in three hours", at_hour(&mut tx, &base, 3).await, after),
        (
            "before the bindings",
            at_hour(&mut tx, &base, -11).await,
            vec![],
        ),
    ] {
        expected.sort();
        assert_eq!(
            rows(&mut tx, AS_ONE_SET, group, &at).await,
            expected,
            "the roster, {what}"
        );
        assert_eq!(
            rows(&mut tx, ONE_BY_ONE, group, &at).await,
            expected,
            "the derivation asked agent by agent, {what}"
        );
    }

    sqlx::query("UPDATE public.groups SET status = 'suspended' WHERE id = $1")
        .bind(group)
        .execute(&mut *tx)
        .await
        .expect("suspend the group");
    let at = at_hour(&mut tx, &base, -3).await;
    assert_eq!(
        rows(&mut tx, AS_ONE_SET, group, &at).await,
        Vec::<Row>::new(),
        "a suspended group has no derived member"
    );
}

/// A small deterministic generator (splitmix64), so a failure names a seed
/// that reproduces it.
struct Dice(u64);

impl Dice {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % n as u64) as usize
    }
    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
    fn pick<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.below(of.len())]
    }
    /// An hour in `from..to`.
    fn hour(&mut self, from: i32, to: i32) -> i32 {
        from + i32::try_from(self.below(usize::try_from(to - from).expect("a range"))).expect("i32")
    }
    /// `Some` hour in `from..to` one time in `n`.
    fn maybe_hour(&mut self, n: usize, from: i32, to: i32) -> Option<i32> {
        self.one_in(n).then(|| self.hour(from, to))
    }
}

struct Team {
    groups: Vec<Uuid>,
    people: Vec<Uuid>,
    copy_holders: BTreeSet<Uuid>,
}

/// Four humans, 24 agents in lineages with reverts, attachments by name and
/// copied (also from a row that is not the parent's), detaches, windows,
/// contexts, and three groups that bind both roles in differing modes.
async fn generate(s: &mut Seed, d: &mut Dice, roles: [&str; 2]) -> Team {
    for role in roles {
        s.role(role).await;
    }
    let mut groups = Vec::new();
    for g in 0..3 {
        let group = s.group().await;
        for role in roles {
            // The last group is all attached mode, the case with the walks.
            let mode = if g == 2 {
                "attached"
            } else {
                d.pick(&["holder", "registered", "attached"])
            };
            let from = d.hour(-10, -5);
            let to = d.maybe_hour(4, from + 1, 3);
            let member = d.pick(&["reader", "writer"]);
            s.bind(group, role, member, mode, from, to).await;
        }
        groups.push(group);
    }
    let mut humans = Vec::new();
    for h in 0..4 {
        let state = if h == 0 {
            "live"
        } else {
            d.pick(&["live", "live", "live", "revoked", "suspended"])
        };
        let human = s.human(state).await;
        for role in roles {
            if h == 0 || !d.one_in(3) {
                let from = d.hour(-10, -4);
                let to = d.maybe_hour(3, from + 1, 5);
                let ended = d.maybe_hour(6, from, 1);
                s.assign(human, role, from, to, ended).await;
            }
        }
        humans.push(human);
    }

    let agents: Vec<Uuid> = (0..24).map(|_| Uuid::new_v4()).collect();
    let mut attached: Vec<(Uuid, usize, &str)> = Vec::new(); // (row, agent, role)
    let mut copy_holders = BTreeSet::new();
    for (n, &agent) in agents.iter().enumerate() {
        let any = d.pick(&humans);
        let human = d.pick(&[humans[0], humans[0], any]);
        match d.below(8) {
            0 => s.allow(agent, human, "live").await,
            1 => {
                let state = d.pick(&["revoked", "suspended"]);
                s.allow(agent, human, state).await;
            }
            2 => {
                let state = d.pick(&["retired", "inactive"]);
                s.link(agent, human, state).await;
            }
            _ => {
                s.link(agent, human, "live").await;
                if d.one_in(6) {
                    s.allow(agent, d.pick(&humans), "revoked").await;
                }
            }
        }
        let context = d.pick(&["job", "job", "job", "other"]);
        s.runs_in(agent, context).await;
        if d.one_in(8) {
            s.runs_in(agent, "third").await;
        }
        let parent = (n > 0 && !d.one_in(5)).then(|| n - 1 - d.below(n.min(3)));
        if let Some(p) = parent {
            s.succeeds(agent, agents[p], d.hour(-10, 3)).await;
        }
        if n > 1 && d.one_in(6) {
            // A revert: an older identity registered again below this one.
            let older = agents[d.below(n - 1)];
            s.succeeds(older, agent, d.hour(-8, 3)).await;
        }
        for role in roles {
            let source = attached
                .iter()
                .rev()
                .find(|(_, a, r)| *r == role && (Some(*a) == parent || d.one_in(12)))
                .map(|(row, ..)| *row);
            if source.is_none() && !d.one_in(3) {
                continue;
            }
            let from = d.hour(-10, -3);
            // Mostly recorded when its window opens, sometimes later.
            let created = d.maybe_hour(5, from, 3).unwrap_or(from);
            let to = d.maybe_hour(6, from + 1, 5);
            let gone = d.maybe_hour(6, from + 1, 3);
            let row = s
                .attach(agent, role, source, [Some(created), Some(from), to, gone])
                .await;
            attached.push((row, n, role));
            if source.is_some() {
                copy_holders.insert(agent);
            }
        }
    }
    let people = humans.into_iter().chain(agents).collect();
    Team {
        groups,
        people,
        copy_holders,
    }
}

/// On generated teams, at `now()` and at instants that fall exactly on the
/// boundaries the rows use, the roster gives the rows (and the order) the
/// derivation gives asked candidate by candidate, and names exactly the
/// people the derivation admits out of EVERYONE, candidate or not.
#[sqlx::test(migrations = "../../migrations")]
async fn the_roster_equals_the_derivation_on_generated_teams(pool: PgPool) {
    let (mut members, mut copies_in, mut copies_out) = (0, 0, 0);
    for seed in 0..12_u64 {
        let mut s = Seed::begin(&pool).await;
        let team = generate(
            &mut s,
            &mut Dice(seed),
            [
                &format!("role:roster-leads-{seed}"),
                &format!("role:roster-crew-{seed}"),
            ],
        )
        .await;
        let base = s.commit().await;
        let mut tx = frozen(&pool).await;
        let mut instants = vec![sqlx::query_scalar("SELECT now()::text")
            .fetch_one(&mut *tx)
            .await
            .expect("now")];
        for h in [-9, -6, -4, -2, -1, 0, 2, 4] {
            instants.push(at_hour(&mut tx, &base, h).await);
        }
        sqlx::raw_sql(
            "CREATE TEMPORARY TABLE answers (at timestamptz, agent uuid, group_id uuid, role text) \
             ON COMMIT DROP",
        )
        .execute(&mut *tx)
        .await
        .expect("a table for the derivation's answers");
        for at in &instants {
            // Everyone, asked about once per instant.
            sqlx::query(
                "INSERT INTO pg_temp.answers \
                 SELECT $2::timestamptz, p.id, d.group_id, d.role FROM unnest($1::uuid[]) AS p(id) \
                  CROSS JOIN LATERAL \
                        public.epigraph_role_derived_memberships(p.id, $2::timestamptz) d",
            )
            .bind(&team.people)
            .bind(at)
            .execute(&mut *tx)
            .await
            .expect("the derivation over everyone");
            for &group in &team.groups {
                let set = rows(&mut tx, AS_ONE_SET, group, at).await;
                assert_eq!(
                    set,
                    rows(&mut tx, FROM_ANSWERS, group, at).await,
                    "seed {seed}, group {group}, at {at}"
                );
                let named: BTreeSet<(Uuid, String)> =
                    set.iter().map(|(a, r, _)| (*a, r.clone())).collect();
                let admitted: Vec<(Uuid, String)> = sqlx::query_as(
                    "SELECT agent, role FROM pg_temp.answers \
                      WHERE at = $1::timestamptz AND group_id = $2",
                )
                .bind(at)
                .bind(group)
                .fetch_all(&mut *tx)
                .await
                .expect("the answers for the group");
                assert_eq!(
                    named,
                    admitted.into_iter().collect(),
                    "seed {seed}, group {group}, at {at}: everyone admitted is listed"
                );
                members += named.len();
                if group == team.groups[2] {
                    let listed: BTreeSet<Uuid> = named.iter().map(|(a, _)| *a).collect();
                    copies_in += team.copy_holders.intersection(&listed).count();
                    copies_out += team.copy_holders.difference(&listed).count();
                }
            }
        }
    }
    println!("members {members}, copy holders listed {copies_in}, not listed {copies_out}");
    assert!(
        members > 500 && copies_in > 50 && copies_out > 50,
        "CALIBRATION: the generated teams have members ({members}) and copy holders on both \
         sides (listed {copies_in}, not listed {copies_out})"
    );
}

/// Calls of `function` in this transaction so far.
async fn calls(conn: &mut sqlx::PgConnection, function: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT COALESCE(sum(calls), 0)::bigint FROM pg_catalog.pg_stat_xact_user_functions \
          WHERE schemaname = 'public' AND funcname = $1",
    )
    .bind(function)
    .fetch_one(conn)
    .await
    .expect("function calls")
}

/// The cost, as calls: for a holder with 60 attached agents (one named, the
/// rest a chain of copies) the roster never calls the derivation and asks
/// about the holder's assignment once. CONTROL: asked one by one, the same
/// rows take one derivation per candidate.
#[sqlx::test(migrations = "../../migrations")]
async fn the_roster_never_asks_agent_by_agent(pool: PgPool) {
    const AGENTS: usize = 60;
    let mut s = Seed::begin(&pool).await;
    s.role(CREW).await;
    let group = s.group().await;
    s.bind(group, CREW, "writer", "attached", -10, None).await;
    let holder = s.human("live").await;
    s.assign(holder, CREW, -10, None, None).await;
    let mut above: Option<(Uuid, Uuid)> = None;
    for _ in 0..AGENTS {
        let agent = Uuid::new_v4();
        s.link(agent, holder, "live").await;
        s.runs_in(agent, "job").await;
        if let Some((parent, _)) = above {
            s.succeeds(agent, parent, -9).await;
        }
        let row = s.attach(agent, CREW, above.map(|(_, r)| r), ALWAYS).await;
        above = Some((agent, row));
    }
    s.commit().await;

    let mut tx = frozen(&pool).await;
    sqlx::query("SET LOCAL track_functions = 'all'")
        .execute(&mut *tx)
        .await
        .expect("count function calls");
    let set = rows(&mut tx, AS_ONE_SET, group, "now").await;
    assert_eq!(set.len(), AGENTS + 1, "the holder and every attached agent");
    assert_eq!(
        (
            calls(&mut tx, "epigraph_role_derived_memberships").await,
            calls(&mut tx, "epigraph_live_role_assignment").await,
        ),
        (0, 1),
        "derivations, and assignment lookups, for the whole roster"
    );
    assert_eq!(rows(&mut tx, ONE_BY_ONE, group, "now").await, set);
    assert_eq!(
        calls(&mut tx, "epigraph_role_derived_memberships").await,
        i64::try_from(AGENTS + 1).expect("i64"),
        "CONTROL: the counter sees a derivation per candidate"
    );
}

async fn body_md5(pool: &PgPool, sig: &str) -> String {
    sqlx::query_scalar("SELECT md5(prosrc) FROM pg_catalog.pg_proc WHERE oid = $1::regprocedure")
        .bind(sig)
        .fetch_one(pool)
        .await
        .expect("body md5")
}

/// The derivation is still the body the roster states as a set. When this
/// fails, a migration re-stated the derivation: give
/// `epigraph_group_role_roster` the same delta in that migration, extend the
/// fixtures here to the new rule, and then move this md5.
#[sqlx::test(migrations = "../../migrations")]
async fn the_derivation_is_the_one_the_roster_states(pool: PgPool) {
    assert_eq!(body_md5(&pool, DERIVATION).await, DERIVATION_MD5);
}

fn below(version: i64) -> Migrator {
    Migrator {
        migrations: Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version < version)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    }
}

async fn migrate(pool: &PgPool, migrator: &Migrator) -> Result<(), String> {
    let mut conn = pool.acquire().await.expect("acquire");
    let r = migrator.run(&mut *conn).await.map_err(|e| e.to_string());
    release_migration_lock(&mut conn).await;
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    r
}

/// Everything about the roster function but its body, as text.
async fn posture(pool: &PgPool) -> String {
    sqlx::query_scalar(
        "SELECT concat_ws(' | ', p.proowner::regrole, p.proacl, p.prosecdef, p.provolatile, \
                          p.proconfig, p.prorows, p.procost, \
                          pg_catalog.pg_get_function_arguments(p.oid), \
                          pg_catalog.pg_get_function_result(p.oid)) \
           FROM pg_catalog.pg_proc p WHERE p.oid = $1::regprocedure",
    )
    .bind(ROSTER)
    .fetch_one(pool)
    .await
    .expect("posture")
}

/// 468 changes the body alone, and its undo puts 165's body back, twice over,
/// with the same posture; over any other body the undo refuses and changes
/// nothing.
#[sqlx::test(migrations = false)]
async fn migration_468_changes_the_body_alone_and_its_undo_restores_it(pool: PgPool) {
    migrate(&pool, &below(468))
        .await
        .expect("migrate below 468");
    let before = posture(&pool).await;
    assert!(
        before.contains("epigraph_maintenance")
            && before.contains("search_path=pg_catalog, pg_temp"),
        "CALIBRATION: {before}"
    );
    assert_eq!(body_md5(&pool, ROSTER).await, PRIOR_ROSTER_MD5);
    migrate(&pool, &below(469)).await.expect("migrate to 468");
    assert_eq!(posture(&pool).await, before, "468 moves only the body");
    let ours = body_md5(&pool, ROSTER).await;
    assert_ne!(ours, PRIOR_ROSTER_MD5);

    let restate = |src: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::raw_sql(&format!(
                "CREATE OR REPLACE FUNCTION public.epigraph_group_role_roster(p_group uuid, \
                                                                              p_at timestamptz) \
                 RETURNS TABLE (out_agent_id uuid, out_role text, out_holder uuid) \
                 LANGUAGE plpgsql STABLE SECURITY DEFINER \
                 SET search_path = pg_catalog, pg_temp AS $x${src}$x$"
            ))
            .execute(&pool)
            .await
            .expect("re-state the roster");
        }
    };
    for run in ["first", "second"] {
        sqlx::raw_sql(UNDO)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} undo: {e}"));
        assert_eq!(body_md5(&pool, ROSTER).await, PRIOR_ROSTER_MD5, "{run}");
        assert_eq!(posture(&pool).await, before, "{run}");
    }

    restate("BEGIN RETURN; END").await;
    let other = body_md5(&pool, ROSTER).await;
    let mut conn = pool.acquire().await.expect("acquire").detach();
    let err = sqlx::raw_sql(UNDO)
        .execute(&mut conn)
        .await
        .expect_err("the undo over another body");
    assert!(
        err.to_string().contains("468-undo") && err.to_string().contains("neither"),
        "{err}"
    );
    drop(conn);
    assert_eq!(body_md5(&pool, ROSTER).await, other, "nothing changed");
}

/// 468 states the derivation's rule, so it refuses to apply over a derivation
/// it was not written against, names it, and leaves the roster alone.
/// CONTROL: with that body back it applies.
#[sqlx::test(migrations = false)]
async fn migration_468_refuses_another_derivation(pool: PgPool) {
    migrate(&pool, &below(468))
        .await
        .expect("migrate below 468");
    let definition: String =
        sqlx::query_scalar("SELECT pg_catalog.pg_get_functiondef($1::regprocedure)")
            .bind(DERIVATION)
            .fetch_one(&pool)
            .await
            .expect("the derivation");
    let changed = definition.replace("p_agent IS NOT NULL", "(p_agent IS NOT NULL)");
    assert_ne!(changed, definition, "CALIBRATION: the body changes");
    sqlx::raw_sql(&changed)
        .execute(&pool)
        .await
        .expect("another derivation");
    let err = migrate(&pool, &below(469))
        .await
        .expect_err("468 over another derivation");
    assert!(
        err.contains("epigraph_role_derived_memberships")
            && err.contains("468 was written against"),
        "{err}"
    );
    assert_eq!(body_md5(&pool, ROSTER).await, PRIOR_ROSTER_MD5);
    sqlx::raw_sql(&definition)
        .execute(&pool)
        .await
        .expect("the derivation back");
    migrate(&pool, &below(469))
        .await
        .expect("CONTROL: 468 applies over 459's derivation");
}
