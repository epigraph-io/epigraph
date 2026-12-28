//! The incremental nightly Atlas refresh (Atlas W9, backlog 1da9ed16) on a
//! fresh database: two teams and public claims, each map first built the way
//! an operator builds it (W5's `apply_hierarchies`, from results the test
//! writes), then refreshed by `run_night` with a fake naming backend.
//!
//! Every read runs as the timer runs it: the `#[sqlx::test]` pool (a
//! BYPASSRLS superuser, the maintenance stand-in) with a BYPASS viewer, so
//! the map predicates are the only thing keeping another team's rows off a
//! map.

#[path = "viewer_fixture.rs"]
mod fixture;

use std::collections::{BTreeMap, BTreeSet};

use epigraph_atlas_contract::{parse_and_validate, LevelDocument, Node};
use epigraph_cli::atlas_layout::force::{layout_group, GroupInput};
use epigraph_cli::atlas_links::build::apply_hierarchies;
use epigraph_cli::atlas_links::files::{LinksComputeVersions, LinksResultDoc, LinksResultTheme};
use epigraph_cli::atlas_meaning::files::{ComputeVersions, ResultDoc, ResultTheme};
use epigraph_cli::atlas_meaning::tree::{group_id, map_key, root_id, WireGroup, WireKind};
use epigraph_cli::atlas_naming::backend::RecordingBackend;
use epigraph_cli::atlas_nightly::build::{run_night, NightOptions};
use epigraph_cli::atlas_nightly::offbox::{OffBox, ThemeCapSplit};
use epigraph_db::repos::atlas_map::{AtlasHierarchy, AtlasMap, MapEpochs, NewMapRun};
use epigraph_db::{AtlasMapRepository, Viewer};
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

const CAP: usize = 100;
const DIM: usize = 1536;
const M: AtlasHierarchy = AtlasHierarchy::Meaning;
const L: AtlasHierarchy = AtlasHierarchy::Links;
const WORLD: Uuid = Uuid::nil();

// ── seeding ─────────────────────────────────────────────────────────────────

async fn team(pool: &PgPool, label: &str) -> Uuid {
    let id = Uuid::new_v4();
    let key: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, $2, 'did:epigraph:test-team:' || $1::text, $3, 'team')",
    )
    .bind(id)
    .bind(label)
    .bind(&key)
    .execute(pool)
    .await
    .expect("seed team");
    id
}

async fn agent(pool: &PgPool, name: &str) -> Uuid {
    let id = Uuid::new_v4();
    let pk: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO agents (id, public_key, agent_type, display_name) \
         VALUES ($1, $2, 'system', $3)",
    )
    .bind(id)
    .bind(&pk)
    .bind(name)
    .execute(pool)
    .await
    .expect("seed agent");
    id
}

/// A 1536-d vector near axis `axis`, jittered by `jitter`.
fn vector(axis: usize, jitter: u32) -> String {
    let mut v = vec![0.0_f32; DIM];
    v[axis % DIM] = 1.0;
    v[(axis + 7 + jitter as usize) % DIM] = 0.01;
    let parts: Vec<String> = v.iter().map(|x| format!("{x}")).collect();
    format!("[{}]", parts.join(","))
}

async fn theme(pool: &PgPool, label: &str, axis: usize) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO claim_themes (label, centroid) VALUES ($1, $2::vector) RETURNING id",
    )
    .bind(label)
    .bind(vector(axis, 0))
    .fetch_one(pool)
    .await
    .expect("seed theme")
}

/// `n` current embedded claims of `theme` (or none), filed by `filer`,
/// owned by `owner` (`None`: public).
async fn claims(
    pool: &PgPool,
    theme: Option<Uuid>,
    filer: Uuid,
    owner: Option<Uuid>,
    n: u32,
    axis: usize,
) -> Vec<Uuid> {
    let mut out = Vec::with_capacity(n as usize);
    for i in 0..n {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                                 visibility, owner_group_id, theme_id, embedding) \
             VALUES (gen_random_uuid(), 'nightly claim ' || gen_random_uuid()::text, \
                     decode(md5(random()::text) || md5(random()::text), 'hex'), 0.7, $1, true, \
                     CASE WHEN $2::uuid IS NULL THEN 'public' ELSE 'group' END, \
                     COALESCE($2, $5), $3, $4::vector) \
             RETURNING id",
        )
        .bind(filer)
        .bind(owner)
        .bind(theme)
        .bind(vector(axis, i))
        .bind(WORLD)
        .fetch_one(pool)
        .await
        .expect("seed claim");
        out.push(id);
    }
    out
}

/// One evidence row on each claim, linked by a stored `evidence -> claim`
/// edge (070 stamps both from the claim). Returns the evidence ids.
async fn evidence_on_each(pool: &PgPool, claims: &[Uuid]) -> Vec<Uuid> {
    let mut out = Vec::new();
    for &c in claims {
        let ev: Uuid = sqlx::query_scalar(
            "INSERT INTO evidence (claim_id, evidence_type, content_hash, raw_content) \
             VALUES ($1, 'document', decode(md5(random()::text) || md5(random()::text), 'hex'), \
                     'evidence text ' || gen_random_uuid()::text) \
             RETURNING id",
        )
        .bind(c)
        .fetch_one(pool)
        .await
        .expect("seed evidence");
        link(pool, ev, "evidence", c, "supports").await;
        out.push(ev);
    }
    out
}

async fn link(pool: &PgPool, source: Uuid, source_type: &str, target: Uuid, rel: &str) {
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, $3, 'claim', $4)",
    )
    .bind(source)
    .bind(source_type)
    .bind(target)
    .bind(rel)
    .execute(pool)
    .await
    .expect("seed edge");
}

/// An evidence-keyed BBA on a binary frame: `m({0}) = 0.7` for `claim`
/// (hypothesis 0), so the `ev -supports-> claim` edge is `exact`, weight 0.7.
async fn exact_mass(pool: &PgPool, ev: Uuid, claim: Uuid, filer: Uuid) {
    let frame: Uuid =
        sqlx::query_scalar("INSERT INTO frames (name, hypotheses) VALUES ($1, $2) RETURNING id")
            .bind(format!("nightly-{}", Uuid::new_v4()))
            .bind(vec!["true".to_string(), "false".to_string()])
            .fetch_one(pool)
            .await
            .expect("seed frame");
    sqlx::query(
        "INSERT INTO claim_frames (claim_id, frame_id, hypothesis_index) VALUES ($1, $2, 0)",
    )
    .bind(claim)
    .bind(frame)
    .execute(pool)
    .await
    .expect("seed claim_frames");
    sqlx::query(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, slot_kind, slot_id, \
                                     masses, evidence_id, source_strength) \
         VALUES ($1, $2, $3, 'evidence', $4, $5, $4, 0.5)",
    )
    .bind(claim)
    .bind(frame)
    .bind(filer)
    .bind(ev)
    .bind(serde_json::json!({"0": 0.7, "0,1": 0.3}))
    .execute(pool)
    .await
    .expect("seed bba");
}

/// Two teams and public claims:
/// * team A, theme `t1`: `a` (30 claims chained by `supports`, an evidence
///   row each, one with an exact mass), `b` (likewise), `u` (20 unlinked),
///   plus `p`, 5 PUBLIC unlinked claims; 148 nodes, so not one leaf;
/// * team A, theme `t2`: 5 claims (one leaf);
/// * team B, theme `t3`: 8 claims (one leaf).
///
/// Each team map also draws `t1`'s public claims, so team B's map holds
/// `t1` (one leaf of `p`) beside `t3`.
struct Corpus {
    a_team: Uuid,
    b_team: Uuid,
    t1: Uuid,
    t2: Uuid,
    t3: Uuid,
    fa: Uuid,
    a: Vec<Uuid>,
    b: Vec<Uuid>,
    u: Vec<Uuid>,
    p: Vec<Uuid>,
    t2c: Vec<Uuid>,
    t3c: Vec<Uuid>,
}

impl Corpus {
    async fn new(pool: &PgPool) -> Self {
        let a_team = team(pool, "nightly team a").await;
        let b_team = team(pool, "nightly team b").await;
        let t1 = theme(pool, "nightly t1", 0).await;
        let t2 = theme(pool, "nightly t2", 300).await;
        let t3 = theme(pool, "nightly t3", 400).await;
        let fa = agent(pool, "Filer A").await;
        let fb = agent(pool, "Filer B").await;
        let fu = agent(pool, "Filer U").await;
        let a = claims(pool, Some(t1), fa, Some(a_team), 30, 0).await;
        let b = claims(pool, Some(t1), fb, Some(a_team), 30, 100).await;
        let ev_a = evidence_on_each(pool, &a).await;
        evidence_on_each(pool, &b).await;
        exact_mass(pool, ev_a[0], a[0], fa).await;
        for w in a.windows(2) {
            link(pool, w[0], "claim", w[1], "supports").await;
        }
        for w in b.windows(2) {
            link(pool, w[0], "claim", w[1], "supports").await;
        }
        let u = claims(pool, Some(t1), fu, Some(a_team), 20, 200).await;
        let p = claims(pool, Some(t1), fu, None, 5, 200).await;
        let t2c = claims(pool, Some(t2), fu, Some(a_team), 5, 300).await;
        let t3c = claims(pool, Some(t3), fu, Some(b_team), 8, 400).await;
        Self {
            a_team,
            b_team,
            t1,
            t2,
            t3,
            fa,
            a,
            b,
            u,
            p,
            t2c,
            t3c,
        }
    }

    fn up(&self) -> BTreeSet<Uuid> {
        self.u.iter().chain(&self.p).copied().collect()
    }
}

fn set(v: &[Uuid]) -> BTreeSet<Uuid> {
    v.iter().copied().collect()
}

fn wire_leaf(id: Uuid, parent: Option<Uuid>, depth: u8, members: &BTreeSet<Uuid>) -> WireGroup {
    WireGroup {
        id,
        parent,
        depth,
        kind: WireKind::Leaf,
        claim_count: u32::try_from(members.len()).unwrap(),
        weight: 0,
        members: Some(members.iter().copied().collect()),
        children: None,
    }
}

/// A flat tree under the theme root, one leaf per part (or one root leaf).
fn flat(map: AtlasMap, h: AtlasHierarchy, theme: Uuid, parts: &[BTreeSet<Uuid>]) -> Vec<WireGroup> {
    let root = root_id(map, h, theme);
    if parts.len() == 1 {
        return vec![wire_leaf(root, None, 0, &parts[0])];
    }
    let ids: Vec<Uuid> = parts.iter().map(|p| group_id(map, h, theme, p)).collect();
    let mut out = vec![WireGroup {
        id: root,
        parent: None,
        depth: 0,
        kind: WireKind::Group,
        claim_count: 0,
        weight: 0,
        members: None,
        children: Some(ids.clone()),
    }];
    for (id, p) in ids.into_iter().zip(parts) {
        out.push(wire_leaf(id, Some(root), 1, p));
    }
    out
}

/// One theme of an operator build: (theme, meaning parts, links parts).
type ThemeParts = (Uuid, Vec<BTreeSet<Uuid>>, Vec<BTreeSet<Uuid>>);

/// The operator's build of `map`, applied as ONE run of both hierarchies.
async fn operator_build(
    pool: &PgPool,
    viewer: &Viewer,
    map: AtlasMap,
    themes: &[ThemeParts],
) -> Uuid {
    let trees: Vec<ThemeTrees> = themes
        .iter()
        .map(|(t, m, l)| (*t, flat(map, M, *t, m), flat(map, L, *t, l)))
        .collect();
    operator_build_trees(pool, viewer, map, &trees).await
}

/// One theme of an operator build as wire trees: (theme, meaning, links).
type ThemeTrees = (Uuid, Vec<WireGroup>, Vec<WireGroup>);

/// [`operator_build`] with any tree shape.
async fn operator_build_trees(
    pool: &PgPool,
    viewer: &Viewer,
    map: AtlasMap,
    themes: &[ThemeTrees],
) -> Uuid {
    let meaning = ResultDoc {
        format: "atlas-meaning-result/1".to_string(),
        map: map_key(map),
        hierarchy: "meaning".to_string(),
        cap: CAP,
        seed: 42,
        versions: ComputeVersions::default(),
        themes: themes
            .iter()
            .map(|(t, m, _)| ResultTheme {
                theme_id: *t,
                id_chunk_cuts: 0,
                groups: m.clone(),
            })
            .collect(),
    };
    let links = LinksResultDoc {
        format: "atlas-links-result/1".to_string(),
        map: map_key(map),
        hierarchy: "links".to_string(),
        cap: CAP,
        seed: 42,
        versions: LinksComputeVersions::default(),
        themes: themes
            .iter()
            .map(|(t, _, l)| LinksResultTheme {
                theme_id: *t,
                id_chunk_cuts: 0,
                embedding_splits: 0,
                groups: l.clone(),
            })
            .collect(),
    };
    let mut conn = pool.acquire().await.unwrap();
    let report = apply_hierarchies(&mut conn, viewer, map, &meaning, &links, CAP, true)
        .await
        .expect("the operator build applies");
    serde_json::from_value(report["run_id"].clone()).unwrap()
}

/// Build all three maps as an operator would.
async fn build_all(pool: &PgPool, viewer: &Viewer, c: &Corpus) {
    operator_build(
        pool,
        viewer,
        AtlasMap::Team(c.a_team),
        &[
            (
                c.t1,
                vec![set(&c.a), set(&c.b), c.up()],
                vec![set(&c.a), set(&c.b), c.up()],
            ),
            (c.t2, vec![set(&c.t2c)], vec![set(&c.t2c)]),
        ],
    )
    .await;
    operator_build(
        pool,
        viewer,
        AtlasMap::Team(c.b_team),
        &[
            (c.t1, vec![set(&c.p)], vec![set(&c.p)]),
            (c.t3, vec![set(&c.t3c)], vec![set(&c.t3c)]),
        ],
    )
    .await;
    operator_build(
        pool,
        viewer,
        AtlasMap::Public,
        &[(c.t1, vec![set(&c.p)], vec![set(&c.p)])],
    )
    .await;
}

/// A deterministic fake model: a name hashed from the prompt.
fn namer() -> RecordingBackend {
    RecordingBackend::new(|prompt: &str| {
        let mut h: u32 = 0x811c_9dc5;
        for b in prompt.bytes() {
            h = (h ^ u32::from(b)).wrapping_mul(0x0100_0193);
        }
        Ok(format!("{{\"name\": \"Topic {h:08x}\"}}"))
    })
}

fn opts() -> NightOptions {
    NightOptions {
        apply: true,
        ..NightOptions::default()
    }
}

async fn night(
    pool: &PgPool,
    viewer: &Viewer,
    backend: &RecordingBackend,
    o: &NightOptions,
) -> Value {
    let mut conn = pool.acquire().await.unwrap();
    let (summary, ok) = run_night(&mut conn, viewer, backend, o)
        .await
        .expect("the night runs");
    assert!(ok, "a map failed: {summary:#}");
    summary
}

fn map_report(summary: &Value, map: AtlasMap) -> &Value {
    summary["maps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["map"] == map_key(map))
        .unwrap_or_else(|| panic!("no report for {}: {summary:#}", map_key(map)))
}

/// The latest finished run of `map`.
async fn latest(pool: &PgPool, map: AtlasMap) -> Uuid {
    let (owner, vis) = map.tenancy();
    sqlx::query_scalar(
        "SELECT id FROM atlas_map_runs WHERE owner_group_id = $1 AND visibility = $2 \
           AND finished_at IS NOT NULL ORDER BY finished_at DESC, id DESC LIMIT 1",
    )
    .bind(owner)
    .bind(vis)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Every stored level of `run`: (hierarchy, group id) -> (theme, payload).
async fn levels(pool: &PgPool, run: Uuid) -> BTreeMap<(String, Uuid), (Uuid, Value)> {
    sqlx::query_as::<_, (String, Uuid, Uuid, Value)>(
        "SELECT hierarchy, group_id, theme_id, payload FROM atlas_map_levels WHERE run_id = $1",
    )
    .bind(run)
    .fetch_all(pool)
    .await
    .unwrap()
    .into_iter()
    .map(|(h, g, t, p)| ((h, g), (t, p)))
    .collect()
}

fn parse(p: &Value) -> LevelDocument {
    parse_and_validate(&serde_json::to_vec(p).unwrap())
        .unwrap_or_else(|v| panic!("a stored level breaks the contract: {v}"))
}

fn relaid(report: &Value) -> BTreeSet<String> {
    report["layout"]["relaid"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k.as_str().unwrap().to_string())
        .collect()
}

// ── the tests ───────────────────────────────────────────────────────────────

/// Done when: a run over a synthetic multi-team corpus completes, every
/// stored level validates, both hierarchies are present, the switches
/// resolve, and leaves carry real nodes, weights, positions and names.
#[sqlx::test(migrations = "../../migrations")]
async fn a_night_over_two_teams_stores_real_validated_levels_in_both_hierarchies(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    build_all(&pool, &viewer, &c).await;
    let backend = namer();
    let summary = night(&pool, &viewer, &backend, &opts()).await;
    assert!(backend.calls() > 0);

    let maps = [
        (AtlasMap::Team(c.a_team), vec![c.t1, c.t2]),
        (AtlasMap::Team(c.b_team), vec![c.t1, c.t3]),
        (AtlasMap::Public, vec![c.t1]),
    ];
    let mut saw_exact = false;
    for (map, themes) in maps {
        let r = map_report(&summary, map);
        assert_eq!(r["status"], "written", "{r:#}");
        let run = latest(&pool, map).await;
        assert_eq!(r["run_id"], serde_json::json!(run));
        let stored = levels(&pool, run).await;
        let ids: BTreeSet<(String, Uuid)> = stored.keys().cloned().collect();
        for t in &themes {
            for h in [M, L] {
                assert!(
                    ids.contains(&(h.as_str().to_string(), root_id(map, h, *t))),
                    "theme {t} has no {} root on {}",
                    h.as_str(),
                    map_key(map)
                );
            }
        }
        for ((h, gid), (_, payload)) in &stored {
            let doc = parse(payload);
            let (switch, name, needs) = match &doc {
                LevelDocument::Group(g) => (g.switch.clone(), g.name.clone(), g.needs_naming),
                LevelDocument::Leaf(l) => (l.switch.clone(), l.name.clone(), l.needs_naming),
            };
            // The switch names a stored level of the other hierarchy.
            let other = if h == "meaning" { "links" } else { "meaning" };
            assert!(
                ids.contains(&(other.to_string(), switch.level_id)),
                "{h}/{gid} switches to a level the run does not hold"
            );
            assert!(name.is_some() && !needs, "{h}/{gid} is unnamed");
            match doc {
                LevelDocument::Leaf(l) => {
                    let claims: Vec<Uuid> = l
                        .nodes
                        .iter()
                        .filter(|n| matches!(n, Node::Claim(_)))
                        .map(Node::id)
                        .collect();
                    assert!(
                        l.nodes.iter().any(|n| matches!(n, Node::Agent(_))),
                        "leaf {gid} has no agent node (a skeleton)"
                    );
                    assert!(!l.edges.is_empty(), "leaf {gid} has no edge");
                    if l.nodes.len() > 1 {
                        assert!(
                            l.nodes.iter().any(|n| match n {
                                Node::Claim(x) => x.x != 0.0 || x.y != 0.0,
                                Node::Agent(x) | Node::Evidence(x) => x.x != 0.0 || x.y != 0.0,
                            }),
                            "leaf {gid} has no position"
                        );
                    }
                    for e in &l.edges {
                        if e.flow_basis == epigraph_atlas_contract::FlowBasis::Exact {
                            assert!((e.flow_weight - 0.7).abs() < 1e-9);
                            saw_exact = true;
                        }
                    }
                    // A team map never draws another team's claim; the
                    // public map only public claims.
                    for cl in claims {
                        match map {
                            AtlasMap::Team(t) if t == c.a_team => {
                                assert!(!c.t3c.contains(&cl), "team B's claim on A's map");
                            }
                            AtlasMap::Team(_) => {
                                assert!(c.t3c.contains(&cl) || c.p.contains(&cl));
                            }
                            AtlasMap::Public => {
                                assert!(c.p.contains(&cl), "a team claim on the public map")
                            }
                        }
                    }
                }
                LevelDocument::Group(g) => {
                    assert!(g.children.iter().all(|ch| ch.r > 0.0 && ch.name.is_some()));
                }
            }
        }
    }
    assert!(saw_exact, "no leaf carries the exact evidence mass");
    // The claim proxy weights are W7's strength x sign (supports: 0.8).
    let run = latest(&pool, AtlasMap::Team(c.a_team)).await;
    let leaf_a = &levels(&pool, run).await[&(
        "meaning".to_string(),
        group_id(AtlasMap::Team(c.a_team), M, c.t1, &set(&c.a)),
    )]
        .1;
    let proxy: Vec<f64> = leaf_a["edges"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["flow_basis"] == "proxy")
        .map(|e| e["flow_weight"].as_f64().unwrap())
        .collect();
    assert_eq!(proxy.len(), 29);
    assert!(proxy.iter().all(|w| (w - 0.8).abs() < 1e-9));
    // A deep meaning level switches to its best links group, not the root.
    let a_map = AtlasMap::Team(c.a_team);
    let mleaf =
        &levels(&pool, run).await[&("meaning".to_string(), group_id(a_map, M, c.t1, &c.up()))].1;
    assert_eq!(
        mleaf["switch"]["level_id"],
        serde_json::json!(group_id(a_map, L, c.t1, &c.up()))
    );
}

/// Done when: two consecutive runs over unchanged input change nothing. The
/// variant built: the second night writes NO run (every level equal to the
/// stored one, `run_id` aside, and the epochs equal), lays nothing out and
/// makes zero model calls.
#[sqlx::test(migrations = "../../migrations")]
async fn a_second_night_over_unchanged_input_writes_nothing_and_calls_no_model(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    build_all(&pool, &viewer, &c).await;
    let backend = namer();
    night(&pool, &viewer, &backend, &opts()).await;
    let calls = backend.calls();
    let maps = [
        AtlasMap::Team(c.a_team),
        AtlasMap::Team(c.b_team),
        AtlasMap::Public,
    ];
    let mut runs = Vec::new();
    for m in maps {
        runs.push(latest(&pool, m).await);
    }
    let second = night(&pool, &viewer, &backend, &opts()).await;
    assert_eq!(backend.calls(), calls, "the second night called the model");
    for (m, run) in maps.into_iter().zip(runs) {
        let r = map_report(&second, m);
        assert_eq!(r["status"], "unchanged", "{r:#}");
        assert_eq!(r["documents_unchanged"], true);
        assert_eq!(r["layout"]["computed"], 0, "{r:#}");
        assert_eq!(r["naming"]["report"]["calls"], 0);
        assert!(relaid(r).is_empty());
        assert_eq!(latest(&pool, m).await, run, "a run was written");
    }
}

/// Done when: a run with new claims touches only the affected groups. One
/// new unthemed claim, near leaf `a`: the theme step assigns it to `t1`, the
/// nightly puts it in meaning leaf `a` and (unlinked) in a new mirror; only
/// those two leaves and the two roots are laid out again or renamed, and
/// every other level keeps its nodes, edges, positions and name.
#[sqlx::test(migrations = "../../migrations")]
async fn a_new_claim_relays_and_renames_only_its_leaf_and_ancestors(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    build_all(&pool, &viewer, &c).await;
    let backend = namer();
    night(&pool, &viewer, &backend, &opts()).await;
    let a_map = AtlasMap::Team(c.a_team);
    let before = levels(&pool, latest(&pool, a_map).await).await;

    let new = claims(&pool, None, c.fa, Some(c.a_team), 1, 0).await[0];
    let calls = backend.calls();
    let summary = night(&pool, &viewer, &backend, &opts()).await;
    let made = backend.calls() - calls;
    assert_eq!(summary["themes"]["assigned"], 1, "{summary:#}");
    let r = map_report(&summary, a_map);
    assert_eq!(r["status"], "written", "{r:#}");
    let mut a2 = set(&c.a);
    a2.insert(new);
    let affected: BTreeSet<String> = [
        format!("meaning/{}", group_id(a_map, M, c.t1, &a2)),
        format!("meaning/{}", root_id(a_map, M, c.t1)),
        format!("links/{}", group_id(a_map, L, c.t1, &set(&[new]))),
        format!("links/{}", root_id(a_map, L, c.t1)),
    ]
    .into();
    assert_eq!(relaid(r), affected, "{r:#}");
    let renamed: BTreeSet<String> = r["naming"]["renamed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k.as_str().unwrap().to_string())
        .collect();
    assert!(
        !renamed.is_empty() && renamed.is_subset(&affected),
        "{renamed:?}"
    );
    // Only the affected levels may cost a model call; every other name is
    // copied by key.
    assert!(
        (1..=affected.len()).contains(&made),
        "{made} model calls for {} affected levels",
        affected.len()
    );
    assert_eq!(r["naming"]["report"]["calls"], made);
    // The other maps did not change at all.
    for m in [AtlasMap::Team(c.b_team), AtlasMap::Public] {
        assert_eq!(map_report(&summary, m)["status"], "unchanged");
    }
    // Every unaffected level keeps its nodes, edges, positions and name.
    let after = levels(&pool, latest(&pool, a_map).await).await;
    let mut kept = 0;
    for ((h, gid), (_, payload)) in &after {
        if affected.contains(&format!("{h}/{gid}")) {
            continue;
        }
        let (_, old) = before
            .get(&(h.clone(), *gid))
            .unwrap_or_else(|| panic!("{h}/{gid} is new but not affected"));
        for k in ["nodes", "edges", "children", "name"] {
            assert_eq!(payload.get(k), old.get(k), "{h}/{gid}: {k} changed");
        }
        kept += 1;
    }
    assert!(kept >= 6, "{kept}");
    // The meaning leaf holds the new claim; the links tree mirrors it.
    let leaf = &after[&("meaning".to_string(), group_id(a_map, M, c.t1, &a2))].1;
    assert!(leaf["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|n| n["id"] == serde_json::json!(new)));
    // The prune kept the map's runs at the default three or fewer.
    let (owner, vis) = a_map.tenancy();
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM atlas_map_runs WHERE owner_group_id = $1 AND visibility = $2",
    )
    .bind(owner)
    .bind(vis)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(n <= 3, "{n} runs kept");
}

/// 26 new team-A claims in `t1`, near `u` (so they join meaning leaf `u+p`),
/// linked to each other twice over: 1,300 edges among 26 claims, past the
/// contract's 1,024 per leaf, so the leaf that takes them must split on
/// edges. Returns the clique.
async fn grow_t1_by_a_clique(pool: &PgPool, c: &Corpus) -> Vec<Uuid> {
    let fx = agent(pool, "Filer X").await;
    let clique = claims(pool, Some(c.t1), fx, Some(c.a_team), 26, 200).await;
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         SELECT s, 'claim', t, 'claim', r \
           FROM unnest($1::uuid[]) s, unnest($1::uuid[]) t, \
                (VALUES ('supports'), ('corroborates')) v(r) \
          WHERE s <> t",
    )
    .bind(&clique)
    .execute(pool)
    .await
    .expect("seed the clique");
    clique
}

/// One new team-A claim in `t1`, near `u`, with 33 evidence rows of its own
/// that all cite each other: 33 + 1,056 + 1 edges among its own 35 nodes,
/// past the contract's 1,024 per leaf. No split can bring ONE claim under
/// the limit. Returns the claim.
async fn dense_claim_in_t1(pool: &PgPool, c: &Corpus) -> Uuid {
    let fx = agent(pool, "Filer X").await;
    let dense = claims(pool, Some(c.t1), fx, Some(c.a_team), 1, 200).await;
    let ev = evidence_on_each(pool, &vec![dense[0]; 33]).await;
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            visibility, owner_group_id) \
         SELECT s, 'evidence', t, 'evidence', 'cites', 'group', $2 \
           FROM unnest($1::uuid[]) s, unnest($1::uuid[]) t \
          WHERE s <> t",
    )
    .bind(&ev)
    .bind(c.a_team)
    .execute(pool)
    .await
    .expect("seed the dense evidence");
    dense[0]
}

/// One new team-A claim in `t1`, near `u`, with an evidence row that shares
/// its id and is linked to it, so theme `t1`'s update fails: the leaf draws
/// a claim node and an evidence node with one id, joined by an edge whose
/// two ends are that id, and the contract refuses both. (`edges` refuses a
/// self-loop only between two rows of one type; the tables do not share an
/// id space.) One more claim joins `t2`.
///
/// This used to link the evidence under a relationship name the contract's
/// pattern refuses; the leaf builder now maps such a name to a contract
/// name (backlog 9de2ebad), so that no longer fails a theme.
async fn break_t1_and_grow_t2(pool: &PgPool, c: &Corpus) -> Uuid {
    let fx = agent(pool, "Filer X").await;
    let bad = claims(pool, Some(c.t1), fx, Some(c.a_team), 1, 200).await;
    sqlx::query(
        "INSERT INTO evidence (id, claim_id, evidence_type, content_hash, raw_content) \
         VALUES ($1, $1, 'document', decode(md5(random()::text) || md5(random()::text), 'hex'), \
                 'twin evidence') ",
    )
    .bind(bad[0])
    .execute(pool)
    .await
    .expect("seed evidence sharing the claim's id");
    link(pool, bad[0], "evidence", bad[0], "supports").await;
    claims(pool, Some(c.t2), c.fa, Some(c.a_team), 1, 300).await[0]
}

/// The edge limit splits, it does not freeze (review finding: a leaf over
/// 1,024 edges used to fail its theme on every night, carried forever). The
/// clique joins leaf `u+p`; the nightly splits that leaf on edges, builds
/// theme `t1` (nothing carried or dropped), every stored level validates and
/// every clique claim is drawn in both hierarchies. The next night over the
/// same input writes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_leaf_over_the_edge_limit_is_split_not_frozen(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    build_all(&pool, &viewer, &c).await;
    let backend = namer();
    night(&pool, &viewer, &backend, &opts()).await;
    let a_map = AtlasMap::Team(c.a_team);
    let clique = grow_t1_by_a_clique(&pool, &c).await;

    let summary = night(&pool, &viewer, &backend, &opts()).await;
    let r = map_report(&summary, a_map);
    assert_eq!(r["status"], "written", "{r:#}");
    for k in ["carried", "dropped", "unbuilt"] {
        assert!(r["themes"][k].as_array().unwrap().is_empty(), "{k}: {r:#}");
    }
    let after = levels(&pool, latest(&pool, a_map).await).await;
    let mut drawn: BTreeMap<String, BTreeSet<Uuid>> = BTreeMap::new();
    for ((h, _), (theme, payload)) in &after {
        if let LevelDocument::Leaf(l) = parse(payload) {
            if *theme == c.t1 {
                for n in &l.nodes {
                    if let Node::Claim(cl) = n {
                        drawn.entry(h.clone()).or_default().insert(cl.id);
                    }
                }
            }
        }
    }
    for h in ["meaning", "links"] {
        let got = drawn.get(h).cloned().unwrap_or_default();
        assert!(
            set(&clique).is_subset(&got),
            "{h}: a clique claim is not drawn"
        );
    }

    let calls = backend.calls();
    let again = night(&pool, &viewer, &backend, &opts()).await;
    assert_eq!(
        map_report(&again, a_map)["status"],
        "unchanged",
        "{again:#}"
    );
    assert_eq!(
        backend.calls(),
        calls,
        "an unchanged night called the model"
    );
}

/// Backlog 8d09e6bc: a claim whose OWN agents and evidence carry more than
/// the contract's 1,024 edges among them used to fail its theme on every
/// night (carried stale or dropped), and no split or operator build could
/// clear it. Now the theme builds: the claim's leaf keeps its heaviest 1,024
/// edges (every attachment still anchored to the claim), the cut is reported
/// per theme, per map and in the run's params, every stored level validates,
/// and the next night over the same input writes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_over_the_edge_limit_builds_its_theme_with_its_heaviest_edges(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    build_all(&pool, &viewer, &c).await;
    let backend = namer();
    night(&pool, &viewer, &backend, &opts()).await;
    let a_map = AtlasMap::Team(c.a_team);
    let dense = dense_claim_in_t1(&pool, &c).await;

    let summary = night(&pool, &viewer, &backend, &opts()).await;
    let r = map_report(&summary, a_map);
    assert_eq!(r["status"], "written", "{r:#}");
    for k in ["carried", "dropped", "unbuilt"] {
        assert!(r["themes"][k].as_array().unwrap().is_empty(), "{k}: {r:#}");
    }
    let run = latest(&pool, a_map).await;
    let after = levels(&pool, run).await;
    let mut dense_leaves = 0;
    for (_, payload) in after.values() {
        let LevelDocument::Leaf(l) = parse(payload) else {
            continue;
        };
        if !l.nodes.iter().any(|n| n.id() == dense) {
            continue;
        }
        dense_leaves += 1;
        assert_eq!(l.edges.len(), 1_024, "the leaf keeps exactly the limit");
        assert_eq!(l.nodes.len(), 35, "every attachment of the claim is drawn");
        let anchored = l
            .edges
            .iter()
            .filter(|e| e.source == dense || e.target == dense)
            .count();
        assert_eq!(anchored, 34, "every attachment keeps its edge to the claim");
    }
    assert_eq!(dense_leaves, 2, "the claim is drawn in both hierarchies");
    let want = serde_json::json!({"capped_leaves": 2, "dropped_edges": 2 * (1_090 - 1_024)});
    assert_eq!(r["leaf_edge_cap"], want, "{r:#}");
    let t1 = r["themes"]["built"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["theme_id"] == serde_json::json!(c.t1))
        .expect("t1 built");
    assert_eq!(t1["stats"]["leaf_edge_cap"], want, "{r:#}");
    let params: Value = sqlx::query_scalar("SELECT params FROM atlas_map_runs WHERE id = $1")
        .bind(run)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(params["leaf_edge_cap"], want);

    let again = night(&pool, &viewer, &backend, &opts()).await;
    assert_eq!(
        map_report(&again, a_map)["status"],
        "unchanged",
        "{again:#}"
    );
}

/// Done when: a drifted theme does not fail the night. Theme `t1` fails;
/// its leaves are unchanged, so its previous levels are carried (both
/// hierarchies, documents equal to the previous run's) while `t2` is
/// updated in the same new run.
#[sqlx::test(migrations = "../../migrations")]
async fn a_theme_that_fails_is_carried_and_the_night_completes(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    build_all(&pool, &viewer, &c).await;
    let backend = namer();
    night(&pool, &viewer, &backend, &opts()).await;
    let a_map = AtlasMap::Team(c.a_team);
    let before = levels(&pool, latest(&pool, a_map).await).await;
    let grown = break_t1_and_grow_t2(&pool, &c).await;

    let summary = night(&pool, &viewer, &backend, &opts()).await;
    let r = map_report(&summary, a_map);
    assert_eq!(r["status"], "written", "{r:#}");
    let carried = r["themes"]["carried"].as_array().unwrap();
    assert_eq!(carried.len(), 1, "{r:#}");
    assert_eq!(carried[0]["theme_id"], serde_json::json!(c.t1));
    assert!(
        carried[0]["error"]
            .as_str()
            .unwrap()
            .contains("breaks the contract"),
        "{r:#}"
    );
    let run = latest(&pool, a_map).await;
    let after = levels(&pool, run).await;
    let mut t1_levels = 0;
    for (k, (theme, payload)) in &before {
        if *theme != c.t1 {
            continue;
        }
        let (_, now) = after.get(k).expect("a carried level is in the new run");
        let mut a = parse(payload);
        let mut b = parse(now);
        for d in [&mut a, &mut b] {
            match d {
                LevelDocument::Group(g) => g.run_id = Uuid::nil(),
                LevelDocument::Leaf(l) => l.run_id = Uuid::nil(),
            }
        }
        assert_eq!(a, b, "carried level {k:?} changed");
        t1_levels += 1;
    }
    assert!(t1_levels >= 8);
    let t2_root = &after[&("meaning".to_string(), root_id(a_map, M, c.t2))].1;
    assert!(t2_root["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|n| n["id"] == serde_json::json!(grown)));
    let params: Value = sqlx::query_scalar("SELECT params FROM atlas_map_runs WHERE id = $1")
        .bind(run)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(params["themes"]["carried"], serde_json::json!([c.t1]));
}

/// A carried theme keeps its levels, not the names in them: an agent whose
/// name changed is labelled there as in a theme built that night.
#[sqlx::test(migrations = "../../migrations")]
async fn a_carried_theme_labels_its_agents_as_they_are_shown_now(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    build_all(&pool, &viewer, &c).await;
    let backend = namer();
    night(&pool, &viewer, &backend, &opts()).await;
    let a_map = AtlasMap::Team(c.a_team);
    let labels = |stored: BTreeMap<(String, Uuid), (Uuid, Value)>| -> BTreeSet<String> {
        stored
            .values()
            .filter(|(theme, _)| *theme == c.t1)
            .filter_map(|(_, payload)| match parse(payload) {
                LevelDocument::Leaf(l) => Some(l.nodes),
                LevelDocument::Group(_) => None,
            })
            .flatten()
            .filter_map(|n| match n {
                Node::Agent(a) if a.id == c.fa => Some(a.label),
                _ => None,
            })
            .collect()
    };
    let before = labels(levels(&pool, latest(&pool, a_map).await).await);
    assert_eq!(before, BTreeSet::from(["Filer A".to_string()]), "PREMISE");

    sqlx::query("UPDATE agents SET display_name = 'Filer Anew' WHERE id = $1")
        .bind(c.fa)
        .execute(&pool)
        .await
        .expect("change the name");
    break_t1_and_grow_t2(&pool, &c).await;
    let summary = night(&pool, &viewer, &backend, &opts()).await;
    let r = map_report(&summary, a_map);
    assert_eq!(
        r["themes"]["carried"][0]["theme_id"],
        serde_json::json!(c.t1),
        "PREMISE: t1 is carried: {r:#}"
    );
    let after = labels(levels(&pool, latest(&pool, a_map).await).await);
    assert_eq!(after, BTreeSet::from(["Filer Anew".to_string()]));
}

/// Backlog 9de2ebad: `edges` takes any non-empty relationship name, and a
/// leaf used to serve the stored one, so ONE edge named outside the
/// contract's pattern (`has-part`) failed its whole theme on every night.
/// Now the leaf serves the name mapped to a contract name (`has_part`), the
/// theme builds, its stats report the mapping, and the next night over the
/// same input writes nothing. A later failure of that theme still carries
/// it: the carry check compares the stored leaves with the mapped names.
#[sqlx::test(migrations = "../../migrations")]
async fn a_relationship_name_outside_the_contract_is_mapped_and_its_theme_builds(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    build_all(&pool, &viewer, &c).await;
    let backend = namer();
    night(&pool, &viewer, &backend, &opts()).await;
    let a_map = AtlasMap::Team(c.a_team);
    let fh = agent(&pool, "Filer H").await;
    let part = claims(&pool, Some(c.t1), fh, Some(c.a_team), 1, 200).await[0];
    let ev = evidence_on_each(&pool, &[part]).await[0];
    link(&pool, ev, "evidence", part, "has-part").await;

    let summary = night(&pool, &viewer, &backend, &opts()).await;
    let r = map_report(&summary, a_map);
    assert_eq!(r["status"], "written", "{r:#}");
    for k in ["carried", "dropped", "unbuilt"] {
        assert!(r["themes"][k].as_array().unwrap().is_empty(), "{k}: {r:#}");
    }
    let t1 = r["themes"]["built"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["theme_id"] == serde_json::json!(c.t1))
        .expect("t1 built");
    assert_eq!(
        t1["stats"]["leaf_relationship_names"],
        serde_json::json!({
            "renamed_edges": 2,
            "distinct_names": 1,
            "names": {"has-part": "has_part"},
        }),
        "{r:#}"
    );
    let after = levels(&pool, latest(&pool, a_map).await).await;
    let mut drawn = 0;
    for (_, payload) in after.values() {
        let LevelDocument::Leaf(l) = parse(payload) else {
            continue;
        };
        assert!(l.edges.iter().all(|e| e.relationship != "has-part"));
        drawn += l
            .edges
            .iter()
            .filter(|e| e.source == ev && e.target == part && e.relationship == "has_part")
            .count();
    }
    assert_eq!(drawn, 2, "the edge is drawn, mapped, in both hierarchies");

    let again = night(&pool, &viewer, &backend, &opts()).await;
    assert_eq!(
        map_report(&again, a_map)["status"],
        "unchanged",
        "{again:#}"
    );

    break_t1_and_grow_t2(&pool, &c).await;
    let third = night(&pool, &viewer, &backend, &opts()).await;
    let r = map_report(&third, a_map);
    assert!(
        r["themes"]["dropped"].as_array().unwrap().is_empty(),
        "{r:#}"
    );
    let carried = r["themes"]["carried"].as_array().unwrap();
    assert_eq!(carried.len(), 1, "{r:#}");
    assert_eq!(carried[0]["theme_id"], serde_json::json!(c.t1));
}

/// The first night after an operator build carries a failing theme too: the
/// previous run holds skeleton leaves (claims only), and every node of them
/// is still drawable, so `t1` keeps its levels (both hierarchies, the same
/// claims in the same leaves) instead of vanishing from the map.
#[sqlx::test(migrations = "../../migrations")]
async fn a_theme_that_fails_on_the_first_night_keeps_its_skeleton_levels(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    build_all(&pool, &viewer, &c).await;
    let a_map = AtlasMap::Team(c.a_team);
    let before = levels(&pool, latest(&pool, a_map).await).await;
    break_t1_and_grow_t2(&pool, &c).await;

    let backend = namer();
    let summary = night(&pool, &viewer, &backend, &opts()).await;
    let r = map_report(&summary, a_map);
    assert_eq!(r["status"], "written", "{r:#}");
    let carried = r["themes"]["carried"].as_array().unwrap();
    assert_eq!(carried.len(), 1, "{r:#}");
    assert_eq!(carried[0]["theme_id"], serde_json::json!(c.t1));
    let after = levels(&pool, latest(&pool, a_map).await).await;
    let claims_of = |p: &Value| -> BTreeSet<String> {
        p["nodes"]
            .as_array()
            .map(|n| {
                n.iter()
                    .filter(|x| x["kind"] == "claim")
                    .map(|x| x["id"].as_str().unwrap().to_string())
                    .collect()
            })
            .unwrap_or_default()
    };
    let mut t1_levels = 0;
    for (k, (theme, payload)) in &before {
        if *theme != c.t1 {
            continue;
        }
        let (_, now) = after.get(k).expect("a carried level is in the new run");
        assert_eq!(claims_of(now), claims_of(payload), "{k:?}");
        parse(now);
        t1_levels += 1;
    }
    assert!(t1_levels >= 8);
}

/// The carry is a leak control: when theme `t1` fails AND one of its claims
/// has left team A's map, `t1` is dropped from the run, not carried, and no
/// stored level of the map names that claim.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_theme_with_a_narrowed_claim_is_dropped_not_carried(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    build_all(&pool, &viewer, &c).await;
    let backend = namer();
    night(&pool, &viewer, &backend, &opts()).await;
    let a_map = AtlasMap::Team(c.a_team);
    break_t1_and_grow_t2(&pool, &c).await;
    let moved = c.a[3];
    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
        .bind(moved)
        .bind(c.b_team)
        .execute(&pool)
        .await
        .expect("move a claim to team B");

    let summary = night(&pool, &viewer, &backend, &opts()).await;
    let r = map_report(&summary, a_map);
    assert_eq!(r["status"], "written", "{r:#}");
    assert!(
        r["themes"]["carried"].as_array().unwrap().is_empty(),
        "{r:#}"
    );
    let dropped = r["themes"]["dropped"].as_array().unwrap();
    assert_eq!(dropped.len(), 1, "{r:#}");
    assert_eq!(dropped[0]["theme_id"], serde_json::json!(c.t1));
    let after = levels(&pool, latest(&pool, a_map).await).await;
    assert!(
        after.values().all(|(t, _)| *t != c.t1),
        "a level of the dropped theme"
    );
    let text = serde_json::to_string(&after.values().map(|(_, p)| p).collect::<Vec<_>>()).unwrap();
    assert!(
        !text.contains(&moved.to_string()),
        "the moved claim is on A's map"
    );
}

/// Done when: pruning keeps exactly K finished runs (of that map only), and
/// an unfinished run older than the newest finished one, but not a newer
/// one.
#[sqlx::test(migrations = "../../migrations")]
async fn pruning_keeps_exactly_k_finished_runs_of_that_map_only(pool: PgPool) {
    let a = AtlasMap::Team(team(&pool, "prune a").await);
    let b = AtlasMap::Team(team(&pool, "prune b").await);
    let mut conn = pool.acquire().await.unwrap();
    let open = |map| NewMapRun {
        map,
        algo: "prune-test".to_string(),
        params: serde_json::json!({}),
        epochs: MapEpochs::default(),
    };
    let stale = AtlasMapRepository::write_run(&mut conn, &open(a))
        .await
        .unwrap();
    let mut finished = Vec::new();
    for _ in 0..5 {
        let r = AtlasMapRepository::write_run(&mut conn, &open(a))
            .await
            .unwrap();
        AtlasMapRepository::finish_run(&mut conn, r).await.unwrap();
        finished.push(r);
    }
    let in_flight = AtlasMapRepository::write_run(&mut conn, &open(a))
        .await
        .unwrap();
    for _ in 0..2 {
        let r = AtlasMapRepository::write_run(&mut conn, &open(b))
            .await
            .unwrap();
        AtlasMapRepository::finish_run(&mut conn, r).await.unwrap();
    }
    assert!(AtlasMapRepository::prune_runs(&mut conn, a, 0)
        .await
        .is_err());
    let deleted = AtlasMapRepository::prune_runs(&mut conn, a, 3)
        .await
        .unwrap();
    assert_eq!(
        deleted, 3,
        "two old finished runs and the stale unfinished one"
    );
    let left: BTreeSet<Uuid> =
        sqlx::query_scalar("SELECT id FROM atlas_map_runs WHERE owner_group_id = $1")
            .bind(a.tenancy().0)
            .fetch_all(&pool)
            .await
            .unwrap()
            .into_iter()
            .collect();
    let want: BTreeSet<Uuid> = finished[2..].iter().copied().chain([in_flight]).collect();
    assert_eq!(left, want);
    assert!(!left.contains(&stale));
    let b_runs: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM atlas_map_runs WHERE owner_group_id = $1")
            .bind(b.tenancy().0)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(b_runs, 2, "another map's runs are untouched");
}

/// Done when: pruning keeps exactly K finished runs, through the nightly
/// itself (`--keep-runs`), not only the repository call: an operator build
/// and three nights that each change team A's map make four runs of it;
/// with `keep_runs = 2` exactly the two newest are left.
#[sqlx::test(migrations = "../../migrations")]
async fn the_nightly_prunes_its_map_to_keep_runs(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    build_all(&pool, &viewer, &c).await;
    let a_map = AtlasMap::Team(c.a_team);
    let backend = namer();
    let o = NightOptions {
        keep_runs: 2,
        ..opts()
    };
    let mut written = Vec::new();
    for k in 0..3_usize {
        claims(&pool, None, c.fa, Some(c.a_team), 1, 0).await;
        let summary = night(&pool, &viewer, &backend, &o).await;
        let r = map_report(&summary, a_map);
        assert_eq!(r["status"], "written", "night {k}: {r:#}");
        written.push(latest(&pool, a_map).await);
    }
    let (owner, vis) = a_map.tenancy();
    let left: BTreeSet<Uuid> = sqlx::query_scalar(
        "SELECT id FROM atlas_map_runs WHERE owner_group_id = $1 AND visibility = $2",
    )
    .bind(owner)
    .bind(vis)
    .fetch_all(&pool)
    .await
    .unwrap()
    .into_iter()
    .collect();
    assert_eq!(
        left,
        set(&written[1..]),
        "exactly the two newest runs are kept"
    );
}

/// The nightly's "a newer run was published meanwhile" path: another
/// session holds team A's publish lock while the nightly builds, publishes a
/// newer run of the map and lets go. The nightly, which built from the
/// older run, writes nothing over it ("superseded"); the newer run stays
/// served.
#[sqlx::test(migrations = "../../migrations")]
async fn a_night_that_finds_a_newer_run_at_publish_writes_nothing(pool: PgPool) {
    use sqlx::Connection;
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    build_all(&pool, &viewer, &c).await;
    let a_map = AtlasMap::Team(c.a_team);
    let backend = namer();
    night(&pool, &viewer, &backend, &opts()).await;
    claims(&pool, None, c.fa, Some(c.a_team), 1, 0).await;

    let mut holder = pool.acquire().await.unwrap();
    let mut tx = holder.begin().await.unwrap();
    AtlasMapRepository::lock_map_for_publish(&mut tx, a_map)
        .await
        .unwrap();
    let watcher = pool.clone();
    let publish = async move {
        let mut waited = false;
        for _ in 0..600 {
            waited = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_locks \
                   WHERE locktype = 'advisory' AND NOT granted)",
            )
            .fetch_one(&watcher)
            .await
            .unwrap();
            if waited {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let newer = AtlasMapRepository::write_run(
            &mut tx,
            &NewMapRun {
                map: a_map,
                algo: "operator-rebuild-test".to_string(),
                params: serde_json::json!({}),
                epochs: MapEpochs::default(),
            },
        )
        .await
        .unwrap();
        AtlasMapRepository::finish_run(&mut tx, newer)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        (waited, newer)
    };
    let mut conn = pool.acquire().await.unwrap();
    let o = opts();
    let (ran, (waited, newer)) = tokio::join!(run_night(&mut conn, &viewer, &backend, &o), publish);
    assert!(waited, "the nightly never waited for the publish lock");
    let (summary, ok) = ran.expect("the night runs");
    assert!(ok, "{summary:#}");
    let r = map_report(&summary, a_map);
    assert_eq!(r["status"], "superseded", "{r:#}");
    assert!(r.get("run_id").is_none(), "{r:#}");
    assert_eq!(
        latest(&pool, a_map).await,
        newer,
        "the newer run stays served"
    );
}

/// A claim sealed while the nightly runs (after it read the map, before it
/// published): the run it then publishes, and every stored run, hold neither
/// the claim's text nor a name drawn from it, and are not served. The next
/// night builds from that run, leaves the claim out, names the map again and
/// is served.
///
/// Verified to fail: without the check at the publish the new run holds both.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_sealed_during_the_night_leaves_nothing_in_the_published_run(pool: PgPool) {
    use sqlx::Connection;
    const SECRET: &str = "TOKSECRET";
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    let sealed = c.t2c[0];
    sqlx::query("UPDATE claims SET content = 'Measured ' || $2 || ' in the cell' WHERE id = $1")
        .bind(sealed)
        .bind(SECRET)
        .execute(&pool)
        .await
        .unwrap();
    build_all(&pool, &viewer, &c).await;
    let a_map = AtlasMap::Team(c.a_team);
    // Names a group that drew the claim after it, the others by their prompt.
    let backend = RecordingBackend::new(|prompt: &str| {
        let what = if prompt.contains(SECRET) {
            SECRET.to_string()
        } else {
            prompt.len().to_string()
        };
        Ok(format!("{{\"name\": \"Topic {what}\"}}"))
    });
    night(&pool, &viewer, &backend, &opts()).await;
    let t2_root = root_id(a_map, M, c.t2);
    let before = latest(&pool, a_map).await;
    let LevelDocument::Leaf(drawn) =
        parse(&levels(&pool, before).await[&("meaning".to_string(), t2_root)].1)
    else {
        panic!("t2 is one leaf")
    };
    assert_eq!(
        drawn.name.as_deref(),
        Some("Topic TOKSECRET"),
        "calibration"
    );
    // Whether the map's readers are served its latest run now.
    let served = || async {
        let mut conn = pool.acquire().await.unwrap();
        AtlasMapRepository::level_for_viewer(&mut conn, &viewer, a_map, M, t2_root)
            .await
            .unwrap()
            .expect("the root's level")
            .nothing_left
    };

    claims(&pool, None, c.fa, Some(c.a_team), 1, 0).await;
    let mut holder = pool.acquire().await.unwrap();
    let mut tx = holder.begin().await.unwrap();
    AtlasMapRepository::lock_map_for_publish(&mut tx, a_map)
        .await
        .unwrap();
    let seal = async {
        let mut waited = false;
        for _ in 0..600 {
            waited = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_locks \
                   WHERE locktype = 'advisory' AND NOT granted)",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            if waited {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        fixture::seal_bare_claim(&mut tx, c.a_team, sealed).await;
        tx.commit().await.unwrap();
        waited
    };
    let mut conn = pool.acquire().await.unwrap();
    let o = opts();
    let (ran, waited) = tokio::join!(run_night(&mut conn, &viewer, &backend, &o), seal);
    assert!(waited, "the nightly never waited for the publish lock");
    let (summary, ok) = ran.expect("the night runs");
    assert!(ok, "{summary:#}");
    assert_eq!(map_report(&summary, a_map)["status"], "written");
    let during = latest(&pool, a_map).await;
    assert_ne!(during, before);
    for run in [before, during] {
        let stored = levels(&pool, run).await;
        for (key, (_, payload)) in &stored {
            parse(payload);
            assert!(!payload.to_string().contains(SECRET), "{run} {key:?}");
        }
        let LevelDocument::Leaf(leaf) = parse(&stored[&("meaning".to_string(), t2_root)].1) else {
            panic!("t2 is one leaf")
        };
        assert_eq!((leaf.name, leaf.needs_naming), (None, true));
        let label = leaf.nodes.iter().find_map(|n| match n {
            Node::Claim(n) if n.id == sealed => Some(n.label.clone()),
            _ => None,
        });
        assert_eq!(label.as_deref(), Some("(no text)"), "{run}");
        assert!(run_params(&pool, run).await.get("naming").is_none());
    }
    assert!(!served().await);

    let summary = night(&pool, &viewer, &backend, &opts()).await;
    assert_eq!(map_report(&summary, a_map)["status"], "written");
    let after = levels(&pool, latest(&pool, a_map).await).await;
    for (_, payload) in after.values() {
        let text = payload.to_string();
        assert!(!text.contains(SECRET) && !text.contains(&sealed.to_string()));
        assert!(name_of(&parse(payload)).is_some(), "named again");
    }
    assert!(served().await);
}

/// Claims with no embedding are in no leaf; the map's summary counts them
/// in EVERY theme (review finding: a theme with no embedded member, which
/// has no tree, was not counted). Team A: one unembedded claim in `t1` and
/// two in a theme with no embedded member at all; team B's unembedded claim
/// in that theme is not on A's map.
#[sqlx::test(migrations = "../../migrations")]
async fn unembedded_members_are_counted_in_every_theme_of_the_map(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    build_all(&pool, &viewer, &c).await;
    let t4 = theme(&pool, "nightly t4", 500).await;
    let mut bare = claims(&pool, Some(c.t1), c.fa, Some(c.a_team), 1, 0).await;
    bare.extend(claims(&pool, Some(t4), c.fa, Some(c.a_team), 2, 500).await);
    bare.extend(claims(&pool, Some(t4), c.fa, Some(c.b_team), 1, 500).await);
    sqlx::query("UPDATE claims SET embedding = NULL WHERE id = ANY($1)")
        .bind(&bare)
        .execute(&pool)
        .await
        .unwrap();
    let dry = NightOptions {
        apply: false,
        ..opts()
    };
    let summary = night(&pool, &viewer, &namer(), &dry).await;
    let a = map_report(&summary, AtlasMap::Team(c.a_team));
    assert_eq!(a["unembedded_members"], 3, "{a:#}");
    let b = map_report(&summary, AtlasMap::Team(c.b_team));
    assert_eq!(b["unembedded_members"], 1, "{b:#}");
}

// ── members with no embedding (backlog 029392cb) ────────────────────────────

/// `n` current claims of `theme` with NO embedding.
async fn bare(pool: &PgPool, theme: Uuid, filer: Uuid, owner: Uuid, n: u32) -> Vec<Uuid> {
    let ids = claims(pool, Some(theme), filer, Some(owner), n, 900).await;
    sqlx::query("UPDATE claims SET embedding = NULL WHERE id = ANY($1)")
        .bind(&ids)
        .execute(pool)
        .await
        .unwrap();
    ids
}

/// Every stored leaf of `run` in `h`: leaf id -> (theme, its claims).
async fn leaves_of(
    pool: &PgPool,
    run: Uuid,
    h: AtlasHierarchy,
) -> BTreeMap<Uuid, (Uuid, BTreeSet<Uuid>)> {
    levels(pool, run)
        .await
        .into_iter()
        .filter(|((hh, _), (_, p))| hh == h.as_str() && p["kind"] == "leaf")
        .map(|((_, id), (t, p))| {
            let claims = p["nodes"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|n| n["kind"] == "claim")
                .map(|n| serde_json::from_value(n["id"].clone()).unwrap())
                .collect();
            (id, (t, claims))
        })
        .collect()
}

/// Each claim of `leaves` by the leaf that holds it; a claim in two leaves
/// fails the test.
fn leaf_of_claim(leaves: &BTreeMap<Uuid, (Uuid, BTreeSet<Uuid>)>) -> BTreeMap<Uuid, Uuid> {
    let mut out = BTreeMap::new();
    for (leaf, (_, claims)) in leaves {
        for c in claims {
            assert!(
                out.insert(*c, *leaf).is_none(),
                "claim {c} is in two leaves"
            );
        }
    }
    out
}

async fn run_params(pool: &PgPool, run: Uuid) -> Value {
    sqlx::query_scalar("SELECT params FROM atlas_map_runs WHERE id = $1")
        .bind(run)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The run's record of its "not yet placed" leaves.
fn unplaced_record(params: &Value) -> BTreeSet<Uuid> {
    serde_json::from_value(params["unplaced_leaves"].clone())
        .unwrap_or_else(|e| panic!("no unplaced_leaves record ({e}): {params:#}"))
}

/// Team A's current themed claims of the corpus plus `more`.
fn a_members(c: &Corpus, more: &[&[Uuid]]) -> BTreeSet<Uuid> {
    let mut want: BTreeSet<Uuid> = c.a.iter().chain(&c.b).chain(&c.t2c).copied().collect();
    want.extend(c.up());
    for m in more {
        want.extend(m.iter().copied());
    }
    want
}

/// Asserts where team A's map draws the claims with no embedding: `in_t1`
/// in its own "not yet placed" leaf of `t1`, apart from the clustered claims,
/// and `in_t4` (a theme with no embedded member) as `t4`'s one root leaf;
/// every current themed claim A's map may draw in exactly one leaf of each
/// hierarchy; the meaning leaf switching to the links one; and the run's
/// record naming exactly those leaves.
async fn assert_waiting_leaves(
    pool: &PgPool,
    c: &Corpus,
    t4: Uuid,
    in_t1: &[Uuid],
    in_t4: &[Uuid],
) {
    let a_map = AtlasMap::Team(c.a_team);
    let run = latest(pool, a_map).await;
    for h in [M, L] {
        let leaves = leaves_of(pool, run, h).await;
        let at = leaf_of_claim(&leaves);
        assert_eq!(
            at.keys().copied().collect::<BTreeSet<Uuid>>(),
            a_members(c, &[in_t1, in_t4]),
            "{}: every current themed claim of the map, each once",
            h.as_str()
        );
        let waiting = group_id(a_map, h, c.t1, &set(in_t1));
        assert_eq!(at[&in_t1[0]], waiting, "{}", h.as_str());
        assert_eq!(leaves[&waiting], (c.t1, set(in_t1)));
        assert_eq!(
            leaves.get(&root_id(a_map, h, t4)),
            Some(&(t4, set(in_t4))),
            "{}: t4 is one root leaf",
            h.as_str()
        );
    }
    let stored = levels(pool, run).await;
    let waiting_m = group_id(a_map, M, c.t1, &set(in_t1));
    assert_eq!(
        stored[&("meaning".to_string(), waiting_m)].1["switch"]["level_id"],
        serde_json::json!(group_id(a_map, L, c.t1, &set(in_t1)))
    );
    assert_eq!(
        unplaced_record(&run_params(pool, run).await),
        [
            waiting_m,
            group_id(a_map, L, c.t1, &set(in_t1)),
            root_id(a_map, M, t4),
            root_id(a_map, L, t4),
        ]
        .into_iter()
        .collect()
    );
}

/// Done when (029392cb): every current themed claim a map may draw is in a
/// leaf, also one with no embedding. The nightly puts a theme's members with
/// no embedding in a "not yet placed" leaf apart from its clustered members,
/// and draws a theme with no embedded member as one such root leaf; another
/// team's claim and a retired one stay off the map. A second night over
/// unchanged input writes nothing, and a claim embedded since leaves its
/// waiting leaf and joins its nearest meaning leaf.
#[sqlx::test(migrations = "../../migrations")]
async fn members_with_no_embedding_are_drawn_in_not_yet_placed_leaves(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    build_all(&pool, &viewer, &c).await;
    let t4 = theme(&pool, "nightly t4", 500).await;
    let in_t1 = bare(&pool, c.t1, c.fa, c.a_team, 1).await;
    let in_t4 = bare(&pool, t4, c.fa, c.a_team, 2).await;
    let b_t4 = bare(&pool, t4, c.fa, c.b_team, 1).await;
    let retired = claims(&pool, Some(c.t1), c.fa, Some(c.a_team), 1, 0).await;
    sqlx::query("UPDATE claims SET is_current = false, embedding = NULL WHERE id = ANY($1)")
        .bind(&retired)
        .execute(&pool)
        .await
        .unwrap();
    let a_map = AtlasMap::Team(c.a_team);
    let b_map = AtlasMap::Team(c.b_team);
    let backend = namer();

    let first = night(&pool, &viewer, &backend, &opts()).await;
    for m in [a_map, b_map] {
        assert_eq!(map_report(&first, m)["status"], "written", "{first:#}");
    }
    assert_waiting_leaves(&pool, &c, t4, &in_t1, &in_t4).await;
    let b_run = latest(&pool, b_map).await;
    for h in [M, L] {
        let leaves = leaves_of(&pool, b_run, h).await;
        assert_eq!(leaves[&root_id(b_map, h, t4)], (t4, set(&b_t4)));
        assert!(!leaf_of_claim(&leaves).contains_key(&retired[0]));
    }

    let second = night(&pool, &viewer, &backend, &opts()).await;
    assert_eq!(
        map_report(&second, a_map)["status"],
        "unchanged",
        "{second:#}"
    );

    // Embedded since: placed by meaning, next to its nearest claims (leaf
    // `a`, around axis 0), not kept in the leaf where it waited.
    sqlx::query("UPDATE claims SET embedding = $2::vector WHERE id = $1")
        .bind(in_t1[0])
        .bind(vector(0, 99))
        .execute(&pool)
        .await
        .unwrap();
    let third = night(&pool, &viewer, &backend, &opts()).await;
    assert_eq!(map_report(&third, a_map)["status"], "written", "{third:#}");
    let run = latest(&pool, a_map).await;
    let at = leaf_of_claim(&leaves_of(&pool, run, M).await);
    assert_eq!(
        at[&in_t1[0]], at[&c.a[0]],
        "placed next to its nearest claims"
    );
    assert_eq!(
        unplaced_record(&run_params(&pool, run).await),
        [root_id(a_map, M, t4), root_id(a_map, L, t4)]
            .into_iter()
            .collect()
    );
}

/// Done when (029392cb): an operator build (W5's apply of both results,
/// which an export computes over the embedded members only) draws the
/// members with no embedding as the nightly does, and records their leaves,
/// so the first night keeps them where they are.
#[sqlx::test(migrations = "../../migrations")]
async fn an_operator_build_draws_members_with_no_embedding_in_not_yet_placed_leaves(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    let t4 = theme(&pool, "nightly t4", 500).await;
    let in_t1 = bare(&pool, c.t1, c.fa, c.a_team, 1).await;
    let in_t4 = bare(&pool, t4, c.fa, c.a_team, 2).await;
    build_all(&pool, &viewer, &c).await;
    assert_waiting_leaves(&pool, &c, t4, &in_t1, &in_t4).await;

    let summary = night(&pool, &viewer, &namer(), &opts()).await;
    let r = map_report(&summary, AtlasMap::Team(c.a_team));
    assert_eq!(r["status"], "written", "{r:#}");
    assert_waiting_leaves(&pool, &c, t4, &in_t1, &in_t4).await;
}

/// Review finding (029392cb): a theme carried from the previous run keeps
/// that run's record of its "not yet placed" leaves. Night 2 fails `t1`,
/// which has a member waiting with no embedding, so `t1`'s levels are
/// carried: the run records both of its waiting leaves (exactly the
/// previous run's). Once `t1` builds again and the waiting member has an
/// embedding, the next night places it by meaning: a record that dropped the
/// carried leaves would keep it in the leaf where it waited.
#[sqlx::test(migrations = "../../migrations")]
async fn a_carried_theme_keeps_its_not_yet_placed_record(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    build_all(&pool, &viewer, &c).await;
    let in_t1 = bare(&pool, c.t1, c.fa, c.a_team, 1).await;
    let a_map = AtlasMap::Team(c.a_team);
    let backend = namer();
    let waiting: BTreeSet<Uuid> = [M, L]
        .into_iter()
        .map(|h| group_id(a_map, h, c.t1, &set(&in_t1)))
        .collect();

    let first = night(&pool, &viewer, &backend, &opts()).await;
    assert_eq!(map_report(&first, a_map)["status"], "written", "{first:#}");
    let run = latest(&pool, a_map).await;
    assert_eq!(unplaced_record(&run_params(&pool, run).await), waiting);

    break_t1_and_grow_t2(&pool, &c).await;
    let second = night(&pool, &viewer, &backend, &opts()).await;
    let r = map_report(&second, a_map);
    assert_eq!(r["status"], "written", "{r:#}");
    let carried = r["themes"]["carried"].as_array().unwrap();
    assert_eq!(carried.len(), 1, "{r:#}");
    assert_eq!(carried[0]["theme_id"], serde_json::json!(c.t1));
    let run = latest(&pool, a_map).await;
    assert_eq!(
        unplaced_record(&run_params(&pool, run).await),
        waiting,
        "the carried theme's waiting leaves, both hierarchies"
    );
    let at = leaf_of_claim(&leaves_of(&pool, run, M).await);
    assert_eq!(at[&in_t1[0]], group_id(a_map, M, c.t1, &set(&in_t1)));

    // `t1` builds again (the claim that broke it is retired) and the
    // waiting member has an embedding: placed next to its nearest claims.
    let n = sqlx::query(
        "UPDATE claims SET is_current = false, embedding = NULL \
          WHERE theme_id = $1 AND id IN (SELECT id FROM evidence)",
    )
    .bind(c.t1)
    .execute(&pool)
    .await
    .unwrap()
    .rows_affected();
    assert_eq!(n, 1, "the claim that shares its id with an evidence row");
    sqlx::query("UPDATE claims SET embedding = $2::vector WHERE id = $1")
        .bind(in_t1[0])
        .bind(vector(0, 99))
        .execute(&pool)
        .await
        .unwrap();
    let third = night(&pool, &viewer, &backend, &opts()).await;
    let r = map_report(&third, a_map);
    assert_eq!(r["status"], "written", "{r:#}");
    assert!(
        r["themes"]["carried"].as_array().unwrap().is_empty(),
        "{r:#}"
    );
    let run = latest(&pool, a_map).await;
    let at = leaf_of_claim(&leaves_of(&pool, run, M).await);
    assert_eq!(
        at[&in_t1[0]], at[&c.a[0]],
        "placed next to its nearest claims"
    );
    assert!(unplaced_record(&run_params(&pool, run).await).is_empty());
}

// ── cross-group links ───────────────────────────────────────────────────────

/// A stored claim-to-claim edge; returns its id.
async fn link_id(pool: &PgPool, source: Uuid, target: Uuid, rel: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', $3) RETURNING id",
    )
    .bind(source)
    .bind(target)
    .bind(rel)
    .fetch_one(pool)
    .await
    .expect("seed edge")
}

/// Force an edge's tenancy (070 stamps it from the endpoints on insert).
async fn force_edge(pool: &PgPool, id: Uuid, visibility: &str, owner: Uuid, co: Option<Uuid>) {
    let n = sqlx::query(
        "UPDATE edges SET visibility = $2, owner_group_id = $3, \
                          co_owner_group_id = $4 WHERE id = $1",
    )
    .bind(id)
    .bind(visibility)
    .bind(owner)
    .bind(co)
    .execute(pool)
    .await
    .expect("force edge tenancy")
    .rows_affected();
    assert_eq!(n, 1);
}

/// [`claims`] of team `owner` in `theme`, with the given ids.
async fn claims_with_ids(
    pool: &PgPool,
    theme: Uuid,
    filer: Uuid,
    owner: Uuid,
    ids: &[Uuid],
    axis: usize,
) -> Vec<Uuid> {
    for (i, id) in ids.iter().enumerate() {
        sqlx::query(
            "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                                 visibility, owner_group_id, theme_id, embedding) \
             VALUES ($1, 'nightly claim ' || $1::text, \
                     decode(md5($1::text) || md5($1::text), 'hex'), 0.7, $2, true, 'group', $3, \
                     $4, $5::vector)",
        )
        .bind(id)
        .bind(filer)
        .bind(owner)
        .bind(theme)
        .bind(vector(axis, u32::try_from(i).unwrap()))
        .execute(pool)
        .await
        .expect("seed claim");
    }
    ids.to_vec()
}

async fn chain(pool: &PgPool, claims: &[Uuid]) {
    for w in claims.windows(2) {
        link(pool, w[0], "claim", w[1], "supports").await;
    }
}

/// A map with links across groups, leaves and themes. Team T:
/// * theme `x1`: leaves `a`, `b`, `c`, `d` of 25 claims each, each chained by
///   `supports` and filed by its own agent (104 nodes, so not one leaf; every
///   claim linked, so no mirror), built as `root -> {A, G -> {B, C}, D}` in
///   both hierarchies;
/// * theme `x2`: 3 claims `t`, one root leaf.
///
/// The links between leaves:
/// * `a1 -> b1` supports (also stored as `SUPPORTS`: one link), `a2 -> b2`
///   refutes, `b4 -> c4` contradicts, `c5 -> a5` elaborates, `d9 -> a9`
///   decomposes_to, `a3 -> t0` cites (another theme);
/// * `d6 -> b6` corroborates, a PUBLIC edge (it counts);
/// * `a6 -> b6` supports, co-owned with team O (never counts);
/// * `a7 -> d7` supports, owned by team O (never counts).
struct Linked {
    team: Uuid,
    x1: Uuid,
    x2: Uuid,
    a: Vec<Uuid>,
    b: Vec<Uuid>,
    c: Vec<Uuid>,
    d: Vec<Uuid>,
    t: Vec<Uuid>,
}

/// The level ids of [`Linked`] in one hierarchy.
struct LinkedIds {
    root: Uuid,
    g: Uuid,
    a: Uuid,
    b: Uuid,
    c: Uuid,
    d: Uuid,
    rt: Uuid,
}

impl Linked {
    async fn new(pool: &PgPool) -> Self {
        let t_team = team(pool, "links team t").await;
        let o_team = team(pool, "links team o").await;
        let x1 = theme(pool, "links x1", 600).await;
        let x2 = theme(pool, "links x2", 900).await;
        let mut parts = Vec::new();
        for (i, name) in ["Filer LA", "Filer LB", "Filer LC", "Filer LD"]
            .into_iter()
            .enumerate()
        {
            let f = agent(pool, name).await;
            let cl = claims(pool, Some(x1), f, Some(t_team), 25, 600 + i * 10).await;
            chain(pool, &cl).await;
            parts.push(cl);
        }
        let ft = agent(pool, "Filer LT").await;
        let t = claims(pool, Some(x2), ft, Some(t_team), 3, 900).await;
        let d = parts.pop().unwrap();
        let c = parts.pop().unwrap();
        let b = parts.pop().unwrap();
        let a = parts.pop().unwrap();
        link(pool, a[1], "claim", b[1], "supports").await;
        link(pool, a[1], "claim", b[1], "SUPPORTS").await;
        link(pool, a[2], "claim", b[2], "refutes").await;
        link(pool, b[4], "claim", c[4], "contradicts").await;
        link(pool, c[5], "claim", a[5], "elaborates").await;
        link(pool, d[9], "claim", a[9], "decomposes_to").await;
        link(pool, a[3], "claim", t[0], "cites").await;
        let public = link_id(pool, d[6], b[6], "corroborates").await;
        force_edge(pool, public, "public", WORLD, None).await;
        let co = link_id(pool, a[6], b[6], "supports").await;
        force_edge(pool, co, "group", t_team, Some(o_team)).await;
        let other = link_id(pool, a[7], d[7], "supports").await;
        force_edge(pool, other, "group", o_team, None).await;
        Self {
            team: t_team,
            x1,
            x2,
            a,
            b,
            c,
            d,
            t,
        }
    }

    fn map(&self) -> AtlasMap {
        AtlasMap::Team(self.team)
    }

    fn ids(&self, h: AtlasHierarchy) -> LinkedIds {
        let m = self.map();
        let bc: BTreeSet<Uuid> = self.b.iter().chain(&self.c).copied().collect();
        LinkedIds {
            root: root_id(m, h, self.x1),
            g: group_id(m, h, self.x1, &bc),
            a: group_id(m, h, self.x1, &set(&self.a)),
            b: group_id(m, h, self.x1, &set(&self.b)),
            c: group_id(m, h, self.x1, &set(&self.c)),
            d: group_id(m, h, self.x1, &set(&self.d)),
            rt: root_id(m, h, self.x2),
        }
    }

    /// `root -> {A, G -> {B, C}, D}` as a wire tree.
    fn tree(&self, h: AtlasHierarchy) -> Vec<WireGroup> {
        let i = self.ids(h);
        let group = |id, parent, depth, children: Vec<Uuid>| WireGroup {
            id,
            parent,
            depth,
            kind: WireKind::Group,
            claim_count: 0,
            weight: 0,
            members: None,
            children: Some(children),
        };
        vec![
            group(i.root, None, 0, vec![i.a, i.g, i.d]),
            wire_leaf(i.a, Some(i.root), 1, &set(&self.a)),
            group(i.g, Some(i.root), 1, vec![i.b, i.c]),
            wire_leaf(i.b, Some(i.g), 2, &set(&self.b)),
            wire_leaf(i.c, Some(i.g), 2, &set(&self.c)),
            wire_leaf(i.d, Some(i.root), 1, &set(&self.d)),
        ]
    }

    async fn build(&self, pool: &PgPool, viewer: &Viewer) {
        let t = set(&self.t);
        operator_build_trees(
            pool,
            viewer,
            self.map(),
            &[
                (self.x1, self.tree(M), self.tree(L)),
                (
                    self.x2,
                    flat(self.map(), M, self.x2, std::slice::from_ref(&t)),
                    flat(self.map(), L, self.x2, std::slice::from_ref(&t)),
                ),
            ],
        )
        .await;
    }
}

type BundleRow = (Uuid, Uuid, u32, i8);
type OutRow = (Uuid, u32, i8, Vec<Uuid>);

/// A stored run's documents of one hierarchy, by level id.
async fn docs_of(pool: &PgPool, run: Uuid, h: AtlasHierarchy) -> BTreeMap<Uuid, LevelDocument> {
    levels(pool, run)
        .await
        .into_iter()
        .filter(|((hh, _), _)| hh == h.as_str())
        .map(|((_, id), (_, p))| (id, parse(&p)))
        .collect()
}

fn bundles_of(docs: &BTreeMap<Uuid, LevelDocument>, id: Uuid) -> BTreeSet<BundleRow> {
    let LevelDocument::Group(g) = &docs[&id] else {
        panic!("{id} is not a group")
    };
    g.bundles
        .iter()
        .map(|b| (b.source, b.target, b.count, b.net_sign))
        .collect()
}

fn targets_of(docs: &BTreeMap<Uuid, LevelDocument>, id: Uuid) -> BTreeSet<(Uuid, Uuid, u8)> {
    let LevelDocument::Group(g) = &docs[&id] else {
        panic!("{id} is not a group")
    };
    g.targets
        .iter()
        .map(|t| (t.level_id, t.theme_id, t.depth))
        .collect()
}

fn outgoing_of(docs: &BTreeMap<Uuid, LevelDocument>, id: Uuid) -> BTreeSet<OutRow> {
    let LevelDocument::Leaf(l) = &docs[&id] else {
        panic!("{id} is not a leaf")
    };
    l.outgoing
        .iter()
        .map(|o| {
            let mut s = o.sources.clone();
            s.sort();
            (o.target.level_id, o.count, o.net_sign, s)
        })
        .collect()
}

fn name_of(doc: &LevelDocument) -> Option<String> {
    match doc {
        LevelDocument::Group(g) => g.name.clone(),
        LevelDocument::Leaf(l) => l.name.clone(),
    }
}

/// The run's documents with `run_id` taken out, serialised: what must stay
/// byte-identical for a level the night did not change.
async fn bodies(pool: &PgPool, run: Uuid) -> BTreeMap<(String, Uuid), Vec<u8>> {
    levels(pool, run)
        .await
        .into_iter()
        .map(|(k, (_, mut p))| {
            p.as_object_mut().unwrap().remove("run_id");
            (k, serde_json::to_vec(&p).unwrap())
        })
        .collect()
}

fn built_ids(r: &Value) -> BTreeSet<Uuid> {
    r["themes"]["built"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| serde_json::from_value(t["theme_id"].clone()).unwrap())
        .collect()
}

/// Done when: a two-theme map with links across groups, leaves and themes
/// stores the expected bundles, targets and outgoing links in both
/// hierarchies. Each outside link points at the shallowest level the viewer
/// can navigate to: the group under the common ancestor in the same theme,
/// the other theme's root (depth 0) across themes. Counts and net signs
/// follow W7's sign rule, and every target carries its own level's name.
#[sqlx::test(migrations = "../../migrations")]
async fn links_across_groups_leaves_and_themes_fill_bundles_targets_and_outgoing(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let l = Linked::new(&pool).await;
    l.build(&pool, &viewer).await;
    let summary = night(&pool, &viewer, &namer(), &opts()).await;
    let r = map_report(&summary, l.map());
    assert_eq!(r["status"], "written", "{r:#}");
    assert_eq!(built_ids(r), [l.x1, l.x2].into(), "{r:#}");
    assert_eq!(r["links"]["dropped_outgoing"], 0, "{r:#}");
    let run = latest(&pool, l.map()).await;
    for h in [M, L] {
        let i = l.ids(h);
        let docs = docs_of(&pool, run, h).await;
        assert_eq!(
            bundles_of(&docs, i.root),
            [
                (i.a, i.g, 2, 0),
                (i.g, i.a, 1, 1),
                (i.a, i.rt, 1, 0),
                (i.d, i.a, 1, 0),
                (i.d, i.g, 1, 1),
            ]
            .into(),
            "{} root",
            h.as_str()
        );
        assert_eq!(targets_of(&docs, i.root), [(i.rt, l.x2, 0)].into());
        // G lists only the links leaving its children: B -> C, and C -> A
        // towards A. The links INTO B (from A and from D) are listed on
        // their source's side only.
        assert_eq!(
            bundles_of(&docs, i.g),
            [(i.b, i.c, 1, -1), (i.c, i.a, 1, 1)].into(),
            "{} G",
            h.as_str()
        );
        assert_eq!(targets_of(&docs, i.g), [(i.a, l.x1, 1)].into());
        let sorted = |v: &[Uuid]| {
            let mut v = v.to_vec();
            v.sort();
            v
        };
        let (a, b, c, d) = (&l.a, &l.b, &l.c, &l.d);
        // Every stub is a link LEAVING its leaf, with the claims it leaves
        // from: c5 -> a5 and d9 -> a9 arrive in A and are not A's stubs;
        // b4 -> c4 is B's, never C's (c4 is the claim contradicted).
        assert_eq!(
            outgoing_of(&docs, i.a),
            [(i.g, 2, 0, sorted(&[a[1], a[2]])), (i.rt, 1, 0, vec![a[3]]),].into(),
            "{} A",
            h.as_str()
        );
        assert_eq!(outgoing_of(&docs, i.b), [(i.c, 1, -1, vec![b[4]])].into());
        assert_eq!(outgoing_of(&docs, i.c), [(i.a, 1, 1, vec![c[5]])].into());
        assert_eq!(
            outgoing_of(&docs, i.d),
            [(i.a, 1, 0, vec![d[9]]), (i.g, 1, 1, vec![d[6]])].into()
        );
        // The other theme's claim is only cited: no stub.
        assert_eq!(outgoing_of(&docs, i.rt), BTreeSet::new());
        // Every link target is named as its own level is.
        for doc in docs.values() {
            let named: Vec<&epigraph_atlas_contract::LinkTarget> = match doc {
                LevelDocument::Group(g) => g.targets.iter().collect(),
                LevelDocument::Leaf(x) => x.outgoing.iter().map(|o| &o.target).collect(),
            };
            for t in named {
                assert!(t.name.is_some());
                assert_eq!(t.name, name_of(&docs[&t.level_id]));
            }
        }
    }
}

/// Done when: a co-owned edge, or one another team owns, never contributes
/// to a bundle, a target or an outgoing link, even between two of the team's
/// own claims; a public edge between them does (the positive control).
#[sqlx::test(migrations = "../../migrations")]
async fn a_co_owned_or_other_teams_edge_never_makes_a_link_but_a_public_one_does(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let l = Linked::new(&pool).await;
    l.build(&pool, &viewer).await;
    night(&pool, &viewer, &namer(), &opts()).await;
    let run = latest(&pool, l.map()).await;
    for h in [M, L] {
        let i = l.ids(h);
        let docs = docs_of(&pool, run, h).await;
        let mut sources = BTreeSet::new();
        for doc in docs.values() {
            if let LevelDocument::Leaf(x) = doc {
                for o in &x.outgoing {
                    sources.extend(o.sources.iter().copied());
                }
            }
        }
        // a6 and a7 have only the co-owned and the other team's edge across
        // leaves; d7 only the other team's.
        for (who, id) in [("a6", l.a[6]), ("a7", l.a[7]), ("d7", l.d[7])] {
            assert!(
                !sources.contains(&id),
                "{}: {who} is a link source",
                h.as_str()
            );
        }
        // The public edge d6 -> b6 counts, listed from its source d6 only.
        assert!(sources.contains(&l.d[6]));
        assert!(!sources.contains(&l.b[6]), "b6 is only linked to");
        let root = bundles_of(&docs, i.root);
        assert!(
            root.contains(&(i.a, i.g, 2, 0)),
            "{}: the co-owned edge counted: {root:?}",
            h.as_str()
        );
        assert!(
            !root.iter().any(|b| (b.0, b.1) == (i.a, i.d)),
            "{}: the other team's edge counted: {root:?}",
            h.as_str()
        );
        assert!(
            root.contains(&(i.d, i.g, 1, 1)),
            "the public edge is missing"
        );
    }
}

/// Done when: a second night over unchanged input, links included, is still
/// unchanged (no run written, so every stored byte stays) with zero model
/// calls; and one new link changes only the levels that list it (the common
/// ancestor's bundle and the source side's stub), every other level
/// byte-identical, with no model call and only its group re-laid.
#[sqlx::test(migrations = "../../migrations")]
async fn links_stay_byte_identical_until_a_link_changes_and_then_only_where_it_passes(
    pool: PgPool,
) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let l = Linked::new(&pool).await;
    l.build(&pool, &viewer).await;
    let backend = namer();
    night(&pool, &viewer, &backend, &opts()).await;
    let first = latest(&pool, l.map()).await;
    let before = bodies(&pool, first).await;
    let calls = backend.calls();

    let second = night(&pool, &viewer, &backend, &opts()).await;
    let r = map_report(&second, l.map());
    assert_eq!(r["status"], "unchanged", "{r:#}");
    assert_eq!(backend.calls(), calls, "the second night called the model");
    assert_eq!(latest(&pool, l.map()).await, first);

    // One more link inside G: B -> C. It changes G (the bundle, re-laid)
    // and B (its stub), never C, which it only arrives in.
    link(&pool, l.b[10], "claim", l.c[10], "supports").await;
    let third = night(&pool, &viewer, &backend, &opts()).await;
    let r = map_report(&third, l.map());
    assert_eq!(r["status"], "written", "{r:#}");
    assert_eq!(backend.calls(), calls, "a new link called the model");
    let after = bodies(&pool, latest(&pool, l.map()).await).await;
    assert_eq!(
        after.keys().collect::<BTreeSet<_>>(),
        before.keys().collect::<BTreeSet<_>>()
    );
    let mut changed = BTreeSet::new();
    for (k, body) in &after {
        if before[k] != *body {
            changed.insert(format!("{}/{}", k.0, k.1));
        }
    }
    let mut want = BTreeSet::new();
    let mut relay = BTreeSet::new();
    for h in [M, L] {
        let i = l.ids(h);
        for id in [i.g, i.b] {
            want.insert(format!("{}/{id}", h.as_str()));
        }
        relay.insert(format!("{}/{}", h.as_str(), i.g));
    }
    assert_eq!(changed, want);
    assert_eq!(relaid(r), relay, "{r:#}");
}

/// Done when: positions pull linked children together. Twelve equal leaves
/// under one root, in two families of six densely linked to each other (as
/// W6's own layout test): the root's linked children sit closer on average
/// than its unlinked ones, in both hierarchies, and closer than W6 places
/// the same children with no bundles (same seed, same sizes).
#[sqlx::test(migrations = "../../migrations")]
async fn the_group_layout_pulls_linked_children_together(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    // Fixed team, theme and claim ids, so every group id (UUIDv5 of the map,
    // the theme and the members) and with them the layout's seeds are the
    // same on every run.
    let t_team = Uuid::from_u128(0x6c61_796f_7574_0001_0000_0000_0000_0001);
    let key: Vec<u8> = t_team.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, 'layout team', 'did:epigraph:test-team:' || $1::text, $2, 'team')",
    )
    .bind(t_team)
    .bind(&key)
    .execute(&pool)
    .await
    .unwrap();
    let y = Uuid::from_u128(0x6c61_796f_7574_0002_0000_0000_0000_0001);
    sqlx::query(
        "INSERT INTO claim_themes (id, label, centroid) VALUES ($1, 'layout y', $2::vector)",
    )
    .bind(y)
    .bind(vector(1000, 0))
    .execute(&pool)
    .await
    .unwrap();
    let mut kids = Vec::new();
    for i in 0..12_u32 {
        let f = agent(&pool, &format!("Filer K{i}")).await;
        let ids: Vec<Uuid> = (0..10_u32)
            .map(|j| {
                Uuid::from_u128(0x6c61_796f_7574_0000_0000_0000_0000_0000 | u128::from(i * 100 + j))
            })
            .collect();
        let cl = claims_with_ids(&pool, y, f, t_team, &ids, 1000 + i as usize * 10).await;
        chain(&pool, &cl).await;
        kids.push(cl);
    }
    for fam in 0..2 {
        for x in 0..6 {
            for z in (x + 1)..6 {
                for k in 0..8 {
                    link(
                        &pool,
                        kids[fam * 6 + x][k],
                        "claim",
                        kids[fam * 6 + z][k],
                        "supports",
                    )
                    .await;
                }
            }
        }
    }
    let map = AtlasMap::Team(t_team);
    let parts: Vec<BTreeSet<Uuid>> = kids.iter().map(|k| set(k)).collect();
    operator_build(&pool, &viewer, map, &[(y, parts.clone(), parts.clone())]).await;
    night(&pool, &viewer, &namer(), &opts()).await;
    let run = latest(&pool, map).await;
    for h in [M, L] {
        let docs = docs_of(&pool, run, h).await;
        let LevelDocument::Group(root) = &docs[&root_id(map, h, y)] else {
            panic!("the root is not a group")
        };
        let ids: Vec<Uuid> = parts.iter().map(|p| group_id(map, h, y, p)).collect();
        // The ratio of the linked pairs' mean distance to the unlinked
        // pairs'.
        let ratio = |at: &BTreeMap<Uuid, (f64, f64)>| {
            let (mut on, mut non, mut off, mut noff) = (0.0, 0.0, 0.0, 0.0);
            for i in 0..12 {
                for j in (i + 1)..12 {
                    let (p, q) = (at[&ids[i]], at[&ids[j]]);
                    let d = ((p.0 - q.0).powi(2) + (p.1 - q.1).powi(2)).sqrt();
                    if i / 6 == j / 6 {
                        on += d;
                        non += 1.0;
                    } else {
                        off += d;
                        noff += 1.0;
                    }
                }
            }
            (on / non) / (off / noff)
        };
        let stored: BTreeMap<Uuid, (f64, f64)> =
            root.children.iter().map(|c| (c.id, (c.x, c.y))).collect();
        // The same level laid out by W6 with the same seed and sizes but no
        // bundles: what the night stored before the links were built.
        let unlinked = layout_group(
            root.level_id,
            &GroupInput::new(
                root.children
                    .iter()
                    .map(|c| (c.id, u64::from(c.claim_count))),
                std::iter::empty(),
            )
            .unwrap(),
        );
        let without: BTreeMap<Uuid, (f64, f64)> = unlinked
            .into_iter()
            .map(|(id, c)| (id, (c.x, c.y)))
            .collect();
        let (with_links, no_links) = (ratio(&stored), ratio(&without));
        assert!(
            with_links < 1.0,
            "{}: linked children sit no closer than unlinked ones ({with_links})",
            h.as_str()
        );
        assert!(
            with_links < no_links - 0.05,
            "{}: the links did not pull their children together ({with_links} against \
             {no_links} without them)",
            h.as_str()
        );
    }
}

/// Done when: over-cap truncation keeps the heaviest and reports the rest.
/// One leaf linked into 65 other themes' root leaves (the contract allows a
/// leaf 64 outgoing targets): 64 targets carry two links, one carries one.
/// The night completes, the light target is the one cut, and the run summary
/// and the run's params count it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_leaf_over_the_outgoing_cap_keeps_its_heaviest_targets_and_the_night_reports_the_rest(
    pool: PgPool,
) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let t_team = team(&pool, "cap team").await;
    let f = agent(&pool, "Filer Z").await;
    let z0 = theme(&pool, "cap z0", 1100).await;
    let hub = claims(&pool, Some(z0), f, Some(t_team), 1, 1100).await[0];
    let n = epigraph_atlas_contract::MAX_LEAF_OUTGOING + 1;
    let mut themes = Vec::new();
    // A run is the whole map, so the operator build holds every theme.
    let mut parts: Vec<ThemeParts> = vec![(z0, vec![set(&[hub])], vec![set(&[hub])])];
    for i in 0..n {
        let z = theme(&pool, &format!("cap z{}", i + 1), 1200 + i).await;
        let k = if i == 0 { 1 } else { 2 };
        let cl = claims(&pool, Some(z), f, Some(t_team), k, 1200 + i).await;
        for c in &cl {
            link(&pool, hub, "claim", *c, "supports").await;
        }
        parts.push((z, vec![set(&cl)], vec![set(&cl)]));
        themes.push(z);
    }
    let map = AtlasMap::Team(t_team);
    operator_build(&pool, &viewer, map, &parts).await;
    let summary = night(&pool, &viewer, &namer(), &opts()).await;
    let r = map_report(&summary, map);
    assert_eq!(r["status"], "written", "{r:#}");
    assert_eq!(built_ids(r).len(), n + 1, "{r:#}");
    // One cut per hierarchy.
    assert_eq!(r["links"]["dropped_outgoing"], 2, "{r:#}");
    assert_eq!(r["links"]["dropped_links"], 2, "{r:#}");
    let run = latest(&pool, map).await;
    let params: Value = sqlx::query_scalar("SELECT params FROM atlas_map_runs WHERE id = $1")
        .bind(run)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(params["links"], r["links"]);
    for h in [M, L] {
        let docs = docs_of(&pool, run, h).await;
        let out = outgoing_of(&docs, root_id(map, h, z0));
        assert_eq!(out.len(), epigraph_atlas_contract::MAX_LEAF_OUTGOING);
        assert!(out.iter().all(|o| o.1 == 2), "a light target was kept");
        assert!(!out.iter().any(|o| o.0 == root_id(map, h, themes[0])));
    }
}

/// Done when (backlog a4fc9750): no stored leaf claim carries a
/// `truth_value`, whatever the claims' stored values. The column mirrors the
/// belief cache for a claim derived from evidence, so serving it as the
/// leaf's colour served a belief value under another name.
#[sqlx::test(migrations = "../../migrations")]
async fn leaf_claims_carry_no_truth_value_mirror(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let l = Linked::new(&pool).await;
    for (i, c) in l.a.iter().chain(&l.t).enumerate() {
        sqlx::query("UPDATE claims SET truth_value = $2 WHERE id = $1")
            .bind(c)
            .bind(0.01 * (i as f64 + 1.0))
            .execute(&pool)
            .await
            .unwrap();
    }
    l.build(&pool, &viewer).await;
    night(&pool, &viewer, &namer(), &opts()).await;
    let drawn: i64 = sqlx::query_scalar("SELECT count(*) FROM claims WHERE theme_id = ANY($1)")
        .bind(vec![l.x1, l.x2])
        .fetch_one(&pool)
        .await
        .unwrap();
    let run = latest(&pool, l.map()).await;
    let mut seen = 0;
    for (_, payload) in levels(&pool, run).await.values() {
        if payload["kind"] != "leaf" {
            continue;
        }
        for n in payload["nodes"].as_array().unwrap() {
            if n["kind"] == "claim" {
                assert!(
                    n.get("truth_value").is_none(),
                    "a stored leaf claim carries a truth_value: {n}"
                );
                seen += 1;
            }
        }
    }
    assert_eq!(seen, 2 * drawn, "every drawn claim, in both hierarchies");
}

// ── the off-box hook (backlog 691d283a) ─────────────────────────────────────

/// A scratch directory, owner-only (the hook refuses any other).
fn private_dir() -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let d = std::env::temp_dir().join(format!("atlas-offbox-test-{}", Uuid::new_v4()));
    std::fs::create_dir(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    d
}

/// An executable shell script at `path`.
fn script(path: &std::path::Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
}

/// A fake off-box command in `dir`: it records its arguments, its whole
/// environment and the export's file names, then copies `result` (a tree
/// the test computed) to the result path. It refuses a call without an
/// export.
fn fake_command(dir: &std::path::Path, result: &std::path::Path) -> std::path::PathBuf {
    let cmd = dir.join("offbox.sh");
    let d = dir.display();
    script(
        &cmd,
        &format!(
            "printf '%s\\n' \"$@\" > {d}/args\nenv > {d}/env\n\
             [ -f \"$2/export.json\" ] || exit 3\nls \"$2\" > {d}/listing\n\
             cp {} \"$3\"",
            result.display()
        ),
    );
    cmd
}

fn offbox(command: std::path::PathBuf, work_dir: std::path::PathBuf) -> OffBox {
    OffBox {
        command,
        work_dir,
        timeout: std::time::Duration::from_secs(60),
        theme_cap_split: None,
    }
}

/// A theme new to team A's map after its build, 60 claims with an evidence
/// row each (121 nodes: over one leaf), so the nightly cannot build it from
/// a previous tree. Returns (theme, its claims).
async fn new_theme_over_one_leaf(pool: &PgPool, c: &Corpus) -> (Uuid, Vec<Uuid>) {
    let tn = theme(pool, "nightly new", 600).await;
    let members = claims(pool, Some(tn), c.fa, Some(c.a_team), 60, 600).await;
    evidence_on_each(pool, &members).await;
    (tn, members)
}

/// The tree an off-box compute would return for `parts` of `theme`.
fn result_file(
    dir: &std::path::Path,
    map: AtlasMap,
    theme: Uuid,
    parts: &[BTreeSet<Uuid>],
) -> std::path::PathBuf {
    result_file_of(dir, map, theme, flat(map, M, theme, parts))
}

/// A result file holding `groups` as `theme`'s tree.
fn result_file_of(
    dir: &std::path::Path,
    map: AtlasMap,
    theme: Uuid,
    groups: Vec<WireGroup>,
) -> std::path::PathBuf {
    let doc = ResultDoc {
        format: "atlas-meaning-result/1".to_string(),
        map: map_key(map),
        hierarchy: "meaning".to_string(),
        cap: CAP,
        seed: 42,
        versions: ComputeVersions::default(),
        themes: vec![ResultTheme {
            theme_id: theme,
            id_chunk_cuts: 0,
            groups,
        }],
    };
    let path = dir.join("prepared.json");
    std::fs::write(&path, serde_json::to_vec(&doc).unwrap()).unwrap();
    path
}

fn ids_of(v: &Value) -> Vec<Value> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|t| t["theme_id"].clone())
        .collect()
}

/// Done when (691d283a): a night with a theme new to the map that does not
/// fit one leaf builds it through the configured off-box command instead of
/// reporting it `unbuilt`. The command gets the export (ids and embeddings
/// files only) and a cleared environment (no database URL), the export is
/// gone afterwards, and the tree it returned is stored in both hierarchies.
#[sqlx::test(migrations = "../../migrations")]
async fn a_new_theme_over_one_leaf_is_built_through_the_offbox_command(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    build_all(&pool, &viewer, &c).await;
    let (tn, members) = new_theme_over_one_leaf(&pool, &c).await;
    let a_map = AtlasMap::Team(c.a_team);
    let parts = vec![set(&members[..30]), set(&members[30..])];
    let dir = private_dir();
    let work = private_dir();
    let cmd = fake_command(&dir, &result_file(&dir, a_map, tn, &parts));
    assert!(
        std::env::var_os("DATABASE_URL").is_some(),
        "precondition: the test process holds a database URL the command must not see"
    );

    // Without the hook the theme is unbuilt (the old behaviour).
    let dry = NightOptions {
        apply: false,
        ..opts()
    };
    let r0 = night(&pool, &viewer, &namer(), &dry).await;
    assert_eq!(
        ids_of(&map_report(&r0, a_map)["themes"]["unbuilt"]),
        vec![serde_json::json!(tn)]
    );

    let o = NightOptions {
        offbox: Some(offbox(cmd, work.clone())),
        ..opts()
    };
    let summary = night(&pool, &viewer, &namer(), &o).await;
    let r = map_report(&summary, a_map);
    assert_eq!(r["status"], "written", "{r:#}");
    assert_eq!(r["offbox"]["status"], "computed", "{r:#}");
    assert_eq!(r["offbox"]["still_unbuilt"], serde_json::json!([]), "{r:#}");
    assert!(ids_of(&r["themes"]["unbuilt"]).is_empty(), "{r:#}");
    assert!(
        ids_of(&r["themes"]["built"]).contains(&serde_json::json!(tn)),
        "{r:#}"
    );

    // The call: kind, export, result; the export held W4's files only and is gone.
    let args: Vec<String> = std::fs::read_to_string(dir.join("args"))
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(args.len(), 3, "{args:?}");
    assert_eq!(args[0], "atlas-meaning");
    let export = std::path::PathBuf::from(&args[1]);
    assert!(export.starts_with(&work), "{args:?}");
    assert!(
        !export.exists(),
        "the export (embeddings) outlived the call"
    );
    let mut listing: Vec<String> = std::fs::read_to_string(dir.join("listing"))
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    listing.sort();
    let mut want = vec![
        "export.json".to_string(),
        format!("{tn}.f32"),
        format!("{tn}.json"),
    ];
    want.sort();
    assert_eq!(listing, want);
    // The environment: nothing of ours but the kept variables.
    let env = std::fs::read_to_string(dir.join("env")).unwrap();
    for line in env.lines() {
        let key = line.split('=').next().unwrap();
        assert!(
            ["PATH", "HOME", "LANG", "PWD", "SHLVL", "_", "OLDPWD"].contains(&key),
            "the off-box command saw {key}"
        );
    }
    assert!(!env.contains("DATABASE_URL"));

    // Stored: the computed meaning tree, and a links tree, for the new theme.
    let after = levels(&pool, latest(&pool, a_map).await).await;
    let root = &after[&("meaning".to_string(), root_id(a_map, M, tn))].1;
    assert_eq!(root["kind"], "group", "{root:#}");
    for p in &parts {
        let leaf = &after[&("meaning".to_string(), group_id(a_map, M, tn, p))].1;
        let claims: BTreeSet<Uuid> = leaf["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|n| n["kind"] == "claim")
            .map(|n| serde_json::from_value(n["id"].clone()).unwrap())
            .collect();
        assert_eq!(&claims, p);
    }
    assert!(after.contains_key(&("links".to_string(), root_id(a_map, L, tn))));
    for d in [&dir, &work] {
        std::fs::remove_dir_all(d).ok();
    }
}

/// A tree the members no longer match (here: one member missing, as when a
/// claim arrived after the export) is refused by W4's check; the theme stays
/// unbuilt with the reason, and the rest of the map is still written.
#[sqlx::test(migrations = "../../migrations")]
async fn an_offbox_tree_that_does_not_match_the_members_leaves_the_theme_unbuilt(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    build_all(&pool, &viewer, &c).await;
    let (tn, members) = new_theme_over_one_leaf(&pool, &c).await;
    let a_map = AtlasMap::Team(c.a_team);
    let dir = private_dir();
    let work = private_dir();
    let short = vec![set(&members[..30]), set(&members[30..59])];
    let cmd = fake_command(&dir, &result_file(&dir, a_map, tn, &short));
    let o = NightOptions {
        offbox: Some(offbox(cmd, work.clone())),
        ..opts()
    };
    let summary = night(&pool, &viewer, &namer(), &o).await;
    let r = map_report(&summary, a_map);
    assert_eq!(r["status"], "written", "{r:#}");
    assert_eq!(
        r["offbox"]["still_unbuilt"],
        serde_json::json!([tn]),
        "{r:#}"
    );
    // Churn, not a broken command: reported, no alert (`night` asserts the
    // night is ok).
    assert_eq!(r["offbox"]["status"], "computed", "{r:#}");
    let unbuilt = r["themes"]["unbuilt"].as_array().unwrap();
    assert!(
        unbuilt[0]["offbox_tree_refused"].as_str().is_some(),
        "{r:#}"
    );
    assert_eq!(unbuilt[0]["offbox_members_changed"], true, "{r:#}");
    let after = levels(&pool, latest(&pool, a_map).await).await;
    assert!(!after.contains_key(&("meaning".to_string(), root_id(a_map, M, tn))));
    assert!(after.contains_key(&("meaning".to_string(), root_id(a_map, M, c.t2))));
    for d in [&dir, &work] {
        std::fs::remove_dir_all(d).ok();
    }
}

/// A dry run ships nothing off the box: the command is never called and no
/// export is written; the report says what an applied night would compute.
#[sqlx::test(migrations = "../../migrations")]
async fn a_dry_run_never_calls_the_offbox_command(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    build_all(&pool, &viewer, &c).await;
    let (tn, members) = new_theme_over_one_leaf(&pool, &c).await;
    let a_map = AtlasMap::Team(c.a_team);
    let dir = private_dir();
    let work = private_dir();
    let cmd = fake_command(&dir, &result_file(&dir, a_map, tn, &[set(&members)]));
    let o = NightOptions {
        apply: false,
        offbox: Some(offbox(cmd, work.clone())),
        ..opts()
    };
    let summary = night(&pool, &viewer, &namer(), &o).await;
    let r = map_report(&summary, a_map);
    assert_eq!(r["offbox"]["status"], "dry_run", "{r:#}");
    assert_eq!(r["offbox"]["would_compute"], serde_json::json!([tn]));
    assert!(!dir.join("args").exists(), "a dry run called the command");
    assert_eq!(
        std::fs::read_dir(&work).unwrap().count(),
        0,
        "a dry run exported"
    );
    for d in [&dir, &work] {
        std::fs::remove_dir_all(d).ok();
    }
}

/// The payload and `max_retries` of the pending `cluster_graph` jobs.
async fn cluster_jobs(pool: &PgPool) -> Vec<(Value, i32)> {
    sqlx::query_as(
        "SELECT payload, max_retries FROM jobs WHERE job_type = 'cluster_graph' AND state = 'pending'",
    )
    .fetch_all(pool)
    .await
    .expect("read the queue")
}

/// A fake split script: it signals `started`, waits for `go`, and then runs
/// `end` (`$DIR` is the test's directory, `$MANIFEST` its manifest argument).
fn waiting_split(dir: &std::path::Path, work: &std::path::Path, end: &str) -> OffBox {
    let d = dir.display();
    let python = dir.join("python.sh");
    script(
        &python,
        &format!(
            "DIR={d}\nMANIFEST=\"${{12}}\"\ntouch {d}/started\n\
             while [ ! -f {d}/go ]; do sleep 0.1; done\n{end}"
        ),
    );
    let mut hook = offbox(std::path::PathBuf::from("/bin/true"), work.to_path_buf());
    hook.theme_cap_split = Some(ThemeCapSplit {
        python,
        script: std::path::PathBuf::from("theme_cap_split.py"),
    });
    hook
}

async fn split_started(dir: &std::path::Path) {
    while !dir.join("started").exists() {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

/// The manifest `theme_cap_split.py` writes, as far as the nightly reads it.
fn split_manifest(dir: &std::path::Path, parent: Uuid, part: Uuid) {
    let doc = serde_json::json!({
        "format": "theme-cap-manifest/1",
        "themes": [{"parent_id": parent, "kept_claim_ids": [],
                    "new_parts": [{"theme_id": part, "claim_ids": []}]}],
        "touched_theme_ids": [parent, part],
        "rebuild_next": ["the first step", "the second step"],
    });
    std::fs::write(dir.join("manifest.json"), doc.to_string()).unwrap();
}

/// What the night reports of a committed split with that manifest.
fn rebuild_needed(parent: Uuid, part: Uuid) -> Value {
    serde_json::json!({
        "status": "needed",
        "touched_theme_ids": [parent, part],
        "rebuild_next": ["the first step", "the second step"],
    })
}

/// A split script that fails after its commit reached the server still leaves
/// stale neighbourhoods: the night reads the new part's id from the manifest,
/// waits for the split's transaction to end, and finds the part in the
/// database. The script here fails while the test, holding the locks its
/// apply would, has not committed yet.
#[sqlx::test(migrations = "../../migrations")]
async fn a_split_that_commits_and_then_fails_is_found_committed(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    let (dir, work) = (private_dir(), private_dir());
    let end = "cp $DIR/manifest.json \"$MANIFEST\"\ntouch $DIR/failed\nexit 1";
    let o = NightOptions {
        theme_cap: 80,
        offbox: Some(waiting_split(&dir, &work, end)),
        ..opts()
    };
    let commit = async {
        split_started(&dir).await;
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM claim_themes WHERE id = $1 FOR UPDATE")
            .bind(c.t1)
            .execute(&mut *tx)
            .await
            .expect("lock the parent");
        let part: Uuid = sqlx::query_scalar(
            "INSERT INTO claim_themes (label, centroid) \
             SELECT 'nightly t1 part 2', centroid FROM claim_themes WHERE id = $1 RETURNING id",
        )
        .bind(c.t1)
        .fetch_one(&mut *tx)
        .await
        .expect("create the part");
        split_manifest(&dir, c.t1, part);
        std::fs::write(dir.join("go"), b"").unwrap();
        while !dir.join("failed").exists() {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        // The night looks while this transaction is still open.
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        tx.commit().await.unwrap();
        part
    };
    let mut conn = pool.acquire().await.unwrap();
    // The check pins its own isolation level.
    sqlx::query("SET default_transaction_isolation = 'repeatable read'")
        .execute(&mut *conn)
        .await
        .unwrap();
    let backend = namer();
    let (outcome, part) = tokio::join!(run_night(&mut conn, &viewer, &backend, &o), commit);
    let (s, ok) = outcome.unwrap();
    let split = &s["themes"]["split"];
    assert!(!ok, "a failed split must fail the night's status");
    assert_eq!(split["status"], "failed", "{s:#}");
    assert_eq!(split["committed"], true, "{s:#}");
    assert_eq!(split["rebuild"], rebuild_needed(c.t1, part), "{s:#}");
    for d in [&dir, &work] {
        std::fs::remove_dir_all(d).ok();
    }
}

/// A theme part as a split leaves it: `split_of` names its parent, and it was
/// made `minutes` ago.
async fn split_part(pool: &PgPool, parent: Uuid, minutes: i32) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO claim_themes (label, centroid, properties, created_at) \
         SELECT 'a part', centroid, jsonb_build_object('split_of', id), \
                now() - make_interval(mins => $2) \
           FROM claim_themes WHERE id = $1 RETURNING id",
    )
    .bind(parent)
    .bind(minutes)
    .fetch_one(pool)
    .await
    .expect("create the part")
}

/// Backlog 30633061: the rebuild a theme split needs is reported every night,
/// a dry run included and with nothing over the cap and no split hook, until
/// a clustering run newer than the split has grouped its themes. A bridge run
/// is not one, and neither is a Louvain run from before the split, or one with
/// no neighbourhoods of a theme that has a claim to place (its neighbourhood
/// pass failed).
///
/// Verified to fail: without the nightly's own look at the database, the
/// first night here has no `themes.rebuild`; when any newer Louvain run
/// counts, the report stops at the run without neighbourhoods.
#[sqlx::test(migrations = "../../migrations")]
async fn a_split_is_reported_until_a_newer_clustering_run_exists(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    let run = |algo: &'static str, minutes: i32| {
        sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO graph_cluster_runs (run_id, cluster_count, degraded, algo, completed_at) \
             VALUES (gen_random_uuid(), 1, FALSE, $1, now() - make_interval(mins => $2)) \
             RETURNING run_id",
        )
        .bind(algo)
        .bind(minutes)
        .fetch_one(&pool)
    };
    let group = |run_id: Uuid, theme: Uuid| {
        sqlx::query(
            "INSERT INTO graph_neighborhoods (run_id, theme_id, label, size) \
             VALUES ($1, $2, 'neighborhood-1', 1)",
        )
        .bind(run_id)
        .bind(theme)
        .execute(&pool)
    };
    let dry = NightOptions {
        apply: false,
        ..opts()
    };
    let rebuild = |s: Value| s["themes"].get("rebuild").cloned();

    run("louvain", 90).await.expect("a run before the splits");
    let s = night(&pool, &viewer, &namer(), &dry).await;
    assert_eq!(rebuild(s), None, "CALIBRATION: no split, no report");

    // The part that keeps its parent's id names itself.
    sqlx::query(
        "UPDATE claim_themes SET properties = jsonb_build_object('split_of', id) WHERE id = $1",
    )
    .bind(c.t1)
    .execute(&pool)
    .await
    .expect("mark the kept part");
    let first = split_part(&pool, c.t1, 60).await;
    let second = split_part(&pool, c.t2, 30).await;
    run("louvain_bridge", 1).await.expect("a bridge run");
    let ids = |v: &[Uuid]| {
        let mut v: Vec<String> = v.iter().map(Uuid::to_string).collect();
        v.sort();
        serde_json::json!(v)
    };
    for (what, o) in [
        ("a dry run", &dry),
        ("a night", &opts()),
        ("the next", &opts()),
    ] {
        let s = night(&pool, &viewer, &namer(), o).await;
        let r = rebuild(s).unwrap_or_else(|| panic!("{what} reports the splits"));
        assert_eq!(r["status"], "needed", "{what}");
        assert_eq!(
            r["touched_theme_ids"],
            ids(&[c.t1, first, c.t2, second]),
            "{what}"
        );
        assert_eq!(
            r["rebuild_next"],
            serde_json::json!(epigraph_cli::atlas_nightly::build::REBUILD_STEPS)
        );
    }

    let between = run("louvain", 45).await.expect("a run between the splits");
    group(between, c.t1).await.expect("its neighbourhoods");
    let s = night(&pool, &viewer, &namer(), &dry).await;
    assert_eq!(
        rebuild(s).expect("the second split")["touched_theme_ids"],
        ids(&[c.t2, second]),
        "a run covers only the splits before it"
    );

    let after = run("louvain", 5).await.expect("a run after both");
    let s = night(&pool, &viewer, &namer(), &dry).await;
    assert_eq!(
        rebuild(s).expect("its neighbourhood pass failed")["touched_theme_ids"],
        ids(&[c.t2, second]),
        "a run without the themes' neighbourhoods does not cover them"
    );
    group(after, c.t2)
        .await
        .expect("the parent's neighbourhoods");
    let s = night(&pool, &viewer, &namer(), &dry).await;
    assert_eq!(rebuild(s), None, "covered: the part has no claim to place");

    sqlx::query(
        "UPDATE claims SET theme_id = $1 \
          WHERE id = (SELECT id FROM claims WHERE theme_id = $2 AND is_current \
                       ORDER BY id LIMIT 1)",
    )
    .bind(second)
    .bind(c.t2)
    .execute(&pool)
    .await
    .expect("move a claim to the part");
    let s = night(&pool, &viewer, &namer(), &dry).await;
    assert!(
        rebuild(s).is_some(),
        "the pass stored the parent's neighbourhoods and not the part's"
    );
    group(after, second)
        .await
        .expect("the part's neighbourhoods");
    let s = night(&pool, &viewer, &namer(), &dry).await;
    assert_eq!(rebuild(s), None, "covered");
}

/// The steps the nightly prints are the split script's own.
#[test]
fn the_rebuild_steps_are_the_split_scripts() {
    let script = include_str!("../../../scripts/theme_cap_split.py");
    let list = script
        .split_once("\nREBUILD_STEPS = [\n")
        .and_then(|(_, rest)| rest.split_once("\n]\n"))
        .expect("the script's list")
        .0;
    let steps: Vec<&str> = list
        .lines()
        .map(|l| l.trim().trim_end_matches(',').trim_matches('"'))
        .collect();
    assert_eq!(steps, epigraph_cli::atlas_nightly::build::REBUILD_STEPS);
}

/// A split that wrote its manifest and then did not commit is not taken for a
/// committed one, although an unrelated change brought its theme under the
/// cap meanwhile.
#[sqlx::test(migrations = "../../migrations")]
async fn a_split_that_did_not_commit_is_not_reported_committed(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    let (dir, work) = (private_dir(), private_dir());
    let end = "cp $DIR/manifest.json \"$MANIFEST\"\nexit 1";
    let o = NightOptions {
        theme_cap: 80,
        offbox: Some(waiting_split(&dir, &work, end)),
        ..opts()
    };
    let change = async {
        split_started(&dir).await;
        split_manifest(&dir, c.t1, Uuid::new_v4());
        sqlx::query("UPDATE claims SET theme_id = $1 WHERE id = ANY($2)")
            .bind(c.t2)
            .bind(&c.b)
            .execute(&pool)
            .await
            .expect("move some members elsewhere");
        std::fs::write(dir.join("go"), b"").unwrap();
    };
    let mut conn = pool.acquire().await.unwrap();
    let backend = namer();
    let (outcome, ()) = tokio::join!(run_night(&mut conn, &viewer, &backend, &o), change);
    let (s, ok) = outcome.unwrap();
    let split = &s["themes"]["split"];
    assert!(!ok);
    assert_eq!(split["still_over_cap"], serde_json::json!([]), "{s:#}");
    assert_eq!(split["committed"], false, "{s:#}");
    assert!(split.get("rebuild").is_none(), "{s:#}");
    assert_eq!(cluster_jobs(&pool).await, vec![]);
    for d in [&dir, &work] {
        std::fs::remove_dir_all(d).ok();
    }
}

/// An error in either read of the themes over the cap is reported and fails
/// the night's status; the night still returns its summary, with what the
/// split did when it is the read after it that fails.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_over_cap_read_does_not_lose_the_summary(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    let (dir, work) = (private_dir(), private_dir());
    let part = theme(&pool, "nightly t1 part 2", 100).await;
    split_manifest(&dir, c.t1, part);
    let end = "cp $DIR/manifest.json \"$MANIFEST\"\necho '{\"status\": \"applied\"}'";
    let o = NightOptions {
        maps: Some(Vec::new()),
        theme_cap: 80,
        offbox: Some(waiting_split(&dir, &work, end)),
        ..opts()
    };
    let break_the_read = async {
        split_started(&dir).await;
        sqlx::query("ALTER TABLE claims RENAME COLUMN is_current TO is_current_away")
            .execute(&pool)
            .await
            .expect("break the read after the split");
        std::fs::write(dir.join("go"), b"").unwrap();
    };
    let mut conn = pool.acquire().await.unwrap();
    let backend = namer();
    let (outcome, ()) = tokio::join!(run_night(&mut conn, &viewer, &backend, &o), break_the_read);
    let (s, ok) = outcome.expect("the night returns its summary");
    let split = &s["themes"]["split"];
    assert!(!ok);
    assert_eq!(split["status"], "applied", "{s:#}");
    assert_eq!(split["committed"], true, "{s:#}");
    assert!(split["still_over_cap_error"].is_string(), "{s:#}");

    // The next night: the first read fails, so nothing is split. The unthemed
    // read uses `is_current` too, and its error ends the night, so here only a
    // themed row's value is unreadable.
    std::fs::remove_file(dir.join("started")).unwrap();
    sqlx::raw_sql(
        "ALTER TABLE claims RENAME COLUMN is_current_away TO is_current; \
         ALTER TABLE claims RENAME TO claims_away; \
         DO $$ BEGIN EXECUTE ( \
           SELECT 'CREATE VIEW claims AS SELECT ' || string_agg( \
                    CASE attname WHEN 'is_current' THEN \
                      'CASE WHEN theme_id IS NULL THEN is_current \
                            ELSE (''unreadable '' || id)::boolean END AS is_current' \
                    ELSE quote_ident(attname) END, ', ' ORDER BY attnum) \
                  || ' FROM claims_away' \
             FROM pg_attribute \
            WHERE attrelid = 'claims_away'::regclass AND attnum > 0 AND NOT attisdropped); \
         END $$",
    )
    .execute(&pool)
    .await
    .expect("break the read of themed claims only");
    let (s, ok) = run_night(&mut conn, &viewer, &backend, &o)
        .await
        .expect("the night returns its summary");
    assert!(!ok);
    let error = s["themes"]["over_cap_error"].as_str().unwrap_or_default();
    assert!(error.contains("unreadable"), "{s:#}");
    assert!(s["themes"].get("split").is_none(), "{s:#}");
    assert!(!dir.join("started").exists(), "nothing was split");
    for d in [&dir, &work] {
        std::fs::remove_dir_all(d).ok();
    }
}

/// Leave `theme` as a seal of its embedded members does: no embedded member,
/// no centroid, and the seal's record naming it (the seal itself is tested in
/// epigraph-db's seal_side_channels).
async fn empty_by_seal(pool: &PgPool, theme: Uuid) {
    use epigraph_db::repos::privatization::{
        SEAL_THEMES_TOUCHED_EVENT, SEAL_TOUCHED_THEME_IDS_KEY,
    };
    for sql in [
        "UPDATE claims SET embedding = NULL WHERE theme_id = $1",
        "UPDATE claim_themes SET centroid = NULL, claim_count = 0 WHERE id = $1",
    ] {
        sqlx::query(sql)
            .bind(theme)
            .execute(pool)
            .await
            .expect("empty the theme");
    }
    let mut details = serde_json::Map::new();
    details.insert(
        SEAL_TOUCHED_THEME_IDS_KEY.to_string(),
        serde_json::json!([theme]),
    );
    sqlx::query("INSERT INTO security_events (event_type, success, details) VALUES ($1, true, $2)")
        .bind(SEAL_THEMES_TOUCHED_EVENT)
        .bind(Value::Object(details))
        .execute(pool)
        .await
        .expect("record the seal");
}

/// Backlog 288801f8: a theme a seal emptied (no centroid, no embedded member,
/// named by the seal's record) is retired by the night, before the maps are
/// read: team A's map, which drew it, is written without it, and its waiting
/// members are unthemed. A dry run only lists it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_theme_a_seal_emptied_is_retired_and_leaves_the_map(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    build_all(&pool, &viewer, &c).await;
    let a_map = AtlasMap::Team(c.a_team);
    let t2_root = ("meaning".to_string(), root_id(a_map, M, c.t2));
    assert!(
        levels(&pool, latest(&pool, a_map).await)
            .await
            .contains_key(&t2_root),
        "CALIBRATION: the map draws the theme before the seal"
    );
    empty_by_seal(&pool, c.t2).await;
    let exists = || async {
        sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM claim_themes WHERE id = $1)")
            .bind(c.t2)
            .fetch_one(&pool)
            .await
            .expect("look the theme up")
    };

    let dry = NightOptions {
        apply: false,
        ..opts()
    };
    let s = night(&pool, &viewer, &namer(), &dry).await;
    let e = &s["themes"]["seal_emptied"];
    assert_eq!(e["status"], "dry_run", "{s:#}");
    assert_eq!(e["would_retire"], serde_json::json!([c.t2]), "{s:#}");
    assert!(exists().await, "a dry run deletes nothing");

    let s = night(&pool, &viewer, &namer(), &opts()).await;
    let e = &s["themes"]["seal_emptied"];
    assert_eq!(e["status"], "applied", "{s:#}");
    assert_eq!(e["retired"], serde_json::json!([c.t2]), "{s:#}");
    assert_eq!(
        serde_json::from_value::<BTreeSet<Uuid>>(e["unthemed_claims"].clone()).unwrap(),
        set(&c.t2c),
        "{s:#}"
    );
    assert!(!exists().await, "the emptied theme is retired");
    let themed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM claims WHERE id = ANY($1) AND theme_id IS NOT NULL",
    )
    .bind(&c.t2c)
    .fetch_one(&pool)
    .await
    .expect("count the themed members");
    assert_eq!(themed, 0, "its waiting members are unthemed");
    assert_eq!(map_report(&s, a_map)["status"], "written", "{s:#}");
    let after = levels(&pool, latest(&pool, a_map).await).await;
    assert!(!after.contains_key(&t2_root));
    assert!(
        after.contains_key(&("meaning".to_string(), root_id(a_map, M, c.t1))),
        "the map's other theme is still drawn"
    );
}

/// A night with more emptied themes to retire than `max_retired_themes`
/// retires none, names them and fails its status, and still builds its maps;
/// a dry run says so too.
#[sqlx::test(migrations = "../../migrations")]
async fn a_night_over_the_retire_limit_retires_nothing_and_fails(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    build_all(&pool, &viewer, &c).await;
    empty_by_seal(&pool, c.t2).await;
    empty_by_seal(&pool, c.t3).await;
    let mut both = vec![c.t2, c.t3];
    both.sort_unstable();
    let o = NightOptions {
        max_retired_themes: 1,
        ..opts()
    };
    let dry = NightOptions {
        apply: false,
        ..o.clone()
    };
    let s = night(&pool, &viewer, &namer(), &dry).await;
    assert_eq!(s["themes"]["seal_emptied"]["over_limit"], true, "{s:#}");

    let mut conn = pool.acquire().await.unwrap();
    let (s, ok) = run_night(&mut conn, &viewer, &namer(), &o).await.unwrap();
    assert!(!ok, "a night over the limit must fail its status");
    let e = &s["themes"]["seal_emptied"];
    assert_eq!(e["status"], "over_limit", "{s:#}");
    assert_eq!(e["not_retired"], serde_json::json!(both), "{s:#}");
    assert_eq!(e["retired"], serde_json::json!([]), "{s:#}");
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM claim_themes WHERE id = ANY($1)")
        .bind(&both)
        .fetch_one(&pool)
        .await
        .expect("count the themes");
    assert_eq!(left, 2);
    assert_eq!(
        map_report(&s, AtlasMap::Team(c.a_team))["status"],
        "written",
        "{s:#}"
    );
}

/// A settle that fails (here: another session holds the batch lock past the
/// settle's timeout) is reported and fails the night's status; the maps are
/// still built.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_settle_fails_the_night_and_the_maps_are_still_built(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    build_all(&pool, &viewer, &c).await;
    let mut batch = pool.begin().await.unwrap();
    epigraph_db::repos::privatization::PrivatizationRepository::begin_batch_conn(&mut batch)
        .await
        .expect("take the batch lock");
    let mut conn = pool.acquire().await.unwrap();
    let backend = namer();
    let o = opts();
    let (s, ok) = tokio::time::timeout(
        std::time::Duration::from_secs(120),
        run_night(&mut conn, &viewer, &backend, &o),
    )
    .await
    .expect("the settle's wait for the batch lock is bounded")
    .unwrap();
    assert!(!ok, "a failed settle must fail the night's status");
    assert_eq!(s["themes"]["seal_emptied"]["status"], "failed", "{s:#}");
    for m in s["maps"].as_array().unwrap() {
        assert_eq!(m["status"], "written", "{s:#}");
    }
    batch.rollback().await.unwrap();
}

/// The real binary, with the assignment step after the settle made to fail:
/// no summary is printed, and stderr still names the retired theme and the
/// unthemed claims.
#[sqlx::test(migrations = "../../migrations")]
async fn the_settles_record_survives_a_later_failure(pool: PgPool) {
    use epigraph_cli::atlas_nightly::build::SETTLED_RECORD;
    let c = Corpus::new(&pool).await;
    empty_by_seal(&pool, c.t2).await;
    claims(&pool, None, c.fa, None, 1, 0).await;
    for sql in [
        "CREATE FUNCTION refuse_assignment() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN RAISE EXCEPTION 'no assignment tonight'; END $$",
        "CREATE TRIGGER refuse_assignment BEFORE UPDATE OF theme_id ON claims \
         FOR EACH ROW WHEN (NEW.theme_id IS NOT NULL) EXECUTE FUNCTION refuse_assignment()",
    ] {
        sqlx::query(sql).execute(&pool).await.expect("arm the trap");
    }
    let url = fixture::database_url_for(&pool).await;
    let done = tokio::process::Command::new(env!("CARGO_BIN_EXE_atlas_nightly"))
        .args(["--apply", "--claude-bin", "/bin/false"])
        .env("DATABASE_URL", &url)
        .env("MAINTENANCE_DATABASE_URL", &url)
        .output()
        .await
        .expect("run the binary");
    let stderr = String::from_utf8_lossy(&done.stderr);
    assert!(!done.status.success());
    assert!(
        done.stdout.is_empty(),
        "CALIBRATION: no summary was printed"
    );
    let line = stderr
        .lines()
        .find_map(|l| l.strip_prefix(SETTLED_RECORD))
        .unwrap_or_else(|| panic!("no record of the settle: {stderr}"));
    let record: Value = serde_json::from_str(line).expect("one JSON object");
    assert_eq!(record["retired"], serde_json::json!([c.t2]));
    assert_eq!(
        serde_json::from_value::<BTreeSet<Uuid>>(record["unthemed_claims"].clone()).unwrap(),
        set(&c.t2c)
    );
    assert!(
        !line.contains("nightly t2"),
        "the record holds ids, no label"
    );
}

/// With `--theme-cap-split`, the themes over the cap are split through W1's
/// `theme_cap_split.py offbox` (export, the command, apply) before the maps
/// are built: called with exactly those themes, the cap, the command and a
/// manifest in the work directory, and its report kept in the summary. A
/// failed split fails the night's status (the alert fires) but the maps are
/// still built.
#[sqlx::test(migrations = "../../migrations")]
async fn themes_over_the_cap_are_split_through_the_theme_cap_script(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    build_all(&pool, &viewer, &c).await;
    let dir = private_dir();
    let work = private_dir();
    let cmd = dir.join("offbox.sh");
    script(&cmd, &format!("touch {}/called", dir.display()));
    let python = dir.join("python.sh");
    script(
        &python,
        &format!(
            "printf '%s\\n' \"$@\" > {d}/split-args\ncp {d}/manifest.json \"${{12}}\"\n\
             echo '{{\"status\": \"applied\", \"manifest\": \"m.json\"}}'",
            d = dir.display()
        ),
    );
    let part = theme(&pool, "nightly t1 part 2", 100).await;
    split_manifest(&dir, c.t1, part);
    let script_path = std::path::PathBuf::from("/opt/epigraph/scripts/theme_cap_split.py");
    let mut hook = offbox(cmd.clone(), work.clone());
    hook.theme_cap_split = Some(ThemeCapSplit {
        python: python.clone(),
        script: script_path.clone(),
    });
    // t1 holds 85 current members; t2 5 and t3 8.
    let o = NightOptions {
        theme_cap: 80,
        offbox: Some(hook.clone()),
        ..opts()
    };

    // A dry run calls nothing.
    let dry = NightOptions {
        apply: false,
        ..o.clone()
    };
    let s = night(&pool, &viewer, &namer(), &dry).await;
    assert_eq!(s["themes"]["split"]["status"], "dry_run", "{s:#}");
    assert_eq!(
        s["themes"]["split"]["would_split"],
        serde_json::json!([c.t1])
    );
    assert!(!dir.join("split-args").exists());
    assert_eq!(cluster_jobs(&pool).await, vec![]);

    // By default a split's rebuild (backlog 30633061) is reported, not
    // enqueued.
    let s = night(&pool, &viewer, &namer(), &o).await;
    assert_eq!(s["themes"]["split"]["status"], "applied", "{s:#}");
    assert_eq!(s["themes"]["split"]["report"]["manifest"], "m.json");
    assert_eq!(
        s["themes"]["split"]["rebuild"],
        rebuild_needed(c.t1, part),
        "{s:#}"
    );
    assert!(s["themes"]["split"].get("cluster_graph").is_none(), "{s:#}");
    assert_eq!(cluster_jobs(&pool).await, vec![]);

    // Asked for, its clustering run is enqueued, for one attempt.
    let o = NightOptions {
        enqueue_cluster_graph: true,
        ..o
    };
    let s = night(&pool, &viewer, &namer(), &o).await;
    assert_eq!(
        s["themes"]["split"]["cluster_graph"]["status"], "enqueued",
        "{s:#}"
    );
    assert_eq!(
        s["themes"]["split"]["rebuild"],
        rebuild_needed(c.t1, part),
        "{s:#}"
    );
    let payload = serde_json::json!({"ClusterGraph": {"resolution": 1.0, "retain_runs": 3}});
    let one = vec![(payload, 1)];
    assert_eq!(cluster_jobs(&pool).await, one);
    let args: Vec<String> = std::fs::read_to_string(dir.join("split-args"))
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    let run_dir = std::path::PathBuf::from(&args[5]);
    assert!(run_dir.starts_with(&work), "{args:?}");
    assert_eq!(
        args,
        vec![
            script_path.display().to_string(),
            "offbox".into(),
            "--command".into(),
            cmd.display().to_string(),
            "--work-dir".into(),
            run_dir.display().to_string(),
            "--cap".into(),
            "80".into(),
            "--timeout".into(),
            "60".into(),
            "--manifest".into(),
            run_dir.join("manifest.json").display().to_string(),
            "--theme-id".into(),
            c.t1.to_string(),
        ]
    );
    assert!(
        !dir.join("called").exists(),
        "no theme needed a meaning tree"
    );

    // The next split finds that job still pending and does not stack another.
    let s = night(&pool, &viewer, &namer(), &o).await;
    assert_eq!(
        s["themes"]["split"]["cluster_graph"]["status"], "already_pending",
        "{s:#}"
    );
    assert_eq!(cluster_jobs(&pool).await, one);
    sqlx::query("DELETE FROM jobs")
        .execute(&pool)
        .await
        .expect("clear the queue");

    // One that cannot be enqueued: reported, and the night not ok.
    sqlx::query(
        "ALTER TABLE jobs ADD CONSTRAINT refuse_clustering CHECK (job_type <> 'cluster_graph')",
    )
    .execute(&pool)
    .await
    .expect("refuse the job");
    {
        let mut conn = pool.acquire().await.unwrap();
        let (s, ok) = run_night(&mut conn, &viewer, &namer(), &o).await.unwrap();
        assert!(!ok, "a rebuild that was not enqueued must fail the status");
        assert_eq!(s["themes"]["split"]["status"], "applied", "{s:#}");
        assert_eq!(
            s["themes"]["split"]["cluster_graph"]["status"], "failed",
            "{s:#}"
        );
    }
    sqlx::query("ALTER TABLE jobs DROP CONSTRAINT refuse_clustering")
        .execute(&pool)
        .await
        .expect("accept the job again");

    // A split that fails: reported, the night not ok, every map still built,
    // and nothing enqueued, since no theme was split.
    script(&python, "exit 1");
    let mut conn = pool.acquire().await.unwrap();
    let (s, ok) = run_night(&mut conn, &viewer, &namer(), &o).await.unwrap();
    assert!(!ok, "a failed split must fail the night's status");
    assert_eq!(s["themes"]["split"]["status"], "failed", "{s:#}");
    assert!(s["themes"]["split"].get("cluster_graph").is_none(), "{s:#}");
    assert_eq!(cluster_jobs(&pool).await, vec![]);
    for m in s["maps"].as_array().unwrap() {
        assert_ne!(m["status"], "failed", "{s:#}");
    }
    for d in [&dir, &work] {
        std::fs::remove_dir_all(d).ok();
    }
}

/// Review finding 1: a tree whose leaves ARE the members but that W4's check
/// still refuses (here a leaf id that is not the minted one, as from a
/// compute host on another version) is a broken command, not churn: the
/// map's call is `failed` and the night's status fails, so the alert fires
/// instead of the theme staying unbuilt silently every night. The rest of
/// the map is still written.
#[sqlx::test(migrations = "../../migrations")]
async fn an_offbox_tree_with_wrong_ids_fails_the_night(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    build_all(&pool, &viewer, &c).await;
    let (tn, members) = new_theme_over_one_leaf(&pool, &c).await;
    let a_map = AtlasMap::Team(c.a_team);
    let dir = private_dir();
    let work = private_dir();
    let parts = vec![set(&members[..30]), set(&members[30..])];
    let mut groups = flat(a_map, M, tn, &parts);
    // Re-id the second leaf consistently (the root's children follow), so
    // only the minted-id check fails; the leaves still cover the members.
    let wrong = Uuid::new_v4();
    let old = groups[2].id;
    groups[2].id = wrong;
    for k in groups[0].children.as_mut().unwrap() {
        if *k == old {
            *k = wrong;
        }
    }
    let cmd = fake_command(&dir, &result_file_of(&dir, a_map, tn, groups));
    let o = NightOptions {
        offbox: Some(offbox(cmd, work.clone())),
        ..opts()
    };
    let mut conn = pool.acquire().await.unwrap();
    let (summary, ok) = run_night(&mut conn, &viewer, &namer(), &o).await.unwrap();
    assert!(
        !ok,
        "a malformed off-box tree must fail the night: {summary:#}"
    );
    let r = map_report(&summary, a_map);
    assert_eq!(r["status"], "written", "{r:#}");
    assert_eq!(r["offbox"]["status"], "failed", "{r:#}");
    assert_eq!(r["offbox"]["malformed"], serde_json::json!([tn]), "{r:#}");
    let unbuilt = r["themes"]["unbuilt"].as_array().unwrap();
    assert_eq!(unbuilt[0]["offbox_members_changed"], false, "{r:#}");
    let after = levels(&pool, latest(&pool, a_map).await).await;
    assert!(!after.contains_key(&("meaning".to_string(), root_id(a_map, M, tn))));
    assert!(after.contains_key(&("meaning".to_string(), root_id(a_map, M, c.t2))));
    for d in [&dir, &work] {
        std::fs::remove_dir_all(d).ok();
    }
}

/// Review finding 7 (ordering half): the split of the over-cap themes runs,
/// and has finished, BEFORE any map is read, so the parts it creates are new
/// themes the same night's map step builds through the meaning hook. The
/// fake meaning command refuses to run unless the split already ran, and the
/// new theme is built.
#[sqlx::test(migrations = "../../migrations")]
async fn the_split_runs_before_the_maps_build_new_themes_through_the_hook(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    build_all(&pool, &viewer, &c).await;
    let (tn, members) = new_theme_over_one_leaf(&pool, &c).await;
    let a_map = AtlasMap::Team(c.a_team);
    let dir = private_dir();
    let work = private_dir();
    let parts = vec![set(&members[..30]), set(&members[30..])];
    let result = result_file(&dir, a_map, tn, &parts);
    let d = dir.display();
    let cmd = dir.join("offbox.sh");
    script(
        &cmd,
        &format!(
            "[ -f {d}/split-ran ] || exit 4\ntouch {d}/meaning-ran\ncp {} \"$3\"",
            result.display()
        ),
    );
    let python = dir.join("python.sh");
    script(
        &python,
        &format!(
            "[ -f {d}/meaning-ran ] && exit 5\ntouch {d}/split-ran\n\
             cp {d}/manifest.json \"${{12}}\"\n\
             echo '{{\"status\": \"applied\", \"manifest\": \"m.json\"}}'"
        ),
    );
    let part = theme(&pool, "nightly t1 part 2", 100).await;
    split_manifest(&dir, c.t1, part);
    let mut hook = offbox(cmd, work.clone());
    hook.theme_cap_split = Some(ThemeCapSplit {
        python,
        script: std::path::PathBuf::from("theme_cap_split.py"),
    });
    // t1 holds 85 current members: over a cap of 80.
    let o = NightOptions {
        theme_cap: 80,
        offbox: Some(hook),
        ..opts()
    };
    let s = night(&pool, &viewer, &namer(), &o).await;
    assert_eq!(s["themes"]["split"]["status"], "applied", "{s:#}");
    let r = map_report(&s, a_map);
    assert_eq!(r["offbox"]["status"], "computed", "{r:#}");
    assert!(
        ids_of(&r["themes"]["built"]).contains(&serde_json::json!(tn)),
        "{r:#}"
    );
    assert!(dir.join("split-ran").exists() && dir.join("meaning-ran").exists());
    for d in [&dir, &work] {
        std::fs::remove_dir_all(d).ok();
    }
}

/// Review finding 6: the summary carries the script's own status, so a run
/// that split nothing is not reported as `applied`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_split_that_split_nothing_is_not_reported_applied(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let c = Corpus::new(&pool).await;
    build_all(&pool, &viewer, &c).await;
    let dir = private_dir();
    let work = private_dir();
    let python = dir.join("python.sh");
    script(
        &python,
        "echo '{\"status\": \"nothing to split\", \"manifest\": null}'",
    );
    let mut hook = offbox(std::path::PathBuf::from("/bin/true"), work.clone());
    hook.theme_cap_split = Some(ThemeCapSplit {
        python,
        script: std::path::PathBuf::from("theme_cap_split.py"),
    });
    let o = NightOptions {
        theme_cap: 80,
        offbox: Some(hook),
        ..opts()
    };
    let s = night(&pool, &viewer, &namer(), &o).await;
    assert_eq!(s["themes"]["split"]["status"], "nothing to split", "{s:#}");
    assert_eq!(
        cluster_jobs(&pool).await,
        vec![],
        "a night that split nothing must not ask for a whole-graph re-cluster"
    );
    for d in [&dir, &work] {
        std::fs::remove_dir_all(d).ok();
    }
}
