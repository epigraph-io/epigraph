//! `epigraph_cli::atom_faithfulness` (backlog `8c0cae6f`): sample recently
//! extracted atoms, judge each against its audience paragraphs with the NLI
//! classifier, label the unfaithful ones `atom-unfaithful`, write nothing on
//! a dry run, and converge.
//!
//! On the test pool's owner login with a bypass viewer: the binary's own
//! shape (maintenance connection, bypass viewer). The NLI is a mock keyed on
//! the exact `(premise, hypothesis)` pair: it answers entailment or
//! contradiction only for the pairing the test intends and neutral for every
//! other, so a swapped premise or a wrong paragraph changes the verdict.

#[path = "viewer_fixture.rs"]
mod fixture;

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use epigraph_cli::atom_faithfulness::{audit, AuditConfig, Verdict, ATOM_UNFAITHFUL_LABEL};
use epigraph_cli::enrichment::nli_client::{NliClassifier, NliError, NliScores};
use sqlx::PgPool;
use uuid::Uuid;

const ENTAIL: NliScores = NliScores {
    entailment: 0.9,
    neutral: 0.07,
    contradiction: 0.03,
};
const CONTRADICT: NliScores = NliScores {
    entailment: 0.03,
    neutral: 0.07,
    contradiction: 0.9,
};
const NEUTRAL: NliScores = NliScores {
    entailment: 0.1,
    neutral: 0.8,
    contradiction: 0.1,
};

/// `Some(scores)` answers that pair, `None` fails it; an unlisted pair is
/// neutral. Records every call.
#[derive(Default)]
struct PairNli {
    pairs: HashMap<(String, String), Option<NliScores>>,
    calls: Mutex<Vec<(String, String)>>,
}

impl PairNli {
    fn on(&mut self, premise: &str, hypothesis: &str, r: Option<NliScores>) {
        self.pairs
            .insert((premise.to_string(), hypothesis.to_string()), r);
    }
}

#[async_trait]
impl NliClassifier for PairNli {
    fn is_active(&self) -> bool {
        true
    }
    async fn classify(&self, premise: &str, hypothesis: &str) -> Result<NliScores, NliError> {
        let key = (premise.to_string(), hypothesis.to_string());
        self.calls.lock().unwrap().push(key.clone());
        match self.pairs.get(&key) {
            Some(Some(s)) => Ok(*s),
            Some(None) => Err(NliError::RequestFailed("HTTP 503".into())),
            None => Ok(NEUTRAL),
        }
    }
}

async fn set_props(pool: &PgPool, id: Uuid, level: i64, source_type: &str) {
    sqlx::query("UPDATE claims SET properties = $2 WHERE id = $1")
        .bind(id)
        .bind(serde_json::json!({"level": level, "source_type": source_type}))
        .execute(pool)
        .await
        .expect("set properties");
}

async fn set_labels(pool: &PgPool, id: Uuid, l: &[&str]) {
    sqlx::query("UPDATE claims SET labels = $2 WHERE id = $1")
        .bind(id)
        .bind(l.iter().map(|s| s.to_string()).collect::<Vec<_>>())
        .execute(pool)
        .await
        .unwrap();
}

async fn labels(pool: &PgPool, id: Uuid) -> Vec<String> {
    sqlx::query_scalar("SELECT labels FROM claims WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

fn has(l: &[String]) -> bool {
    l.iter().any(|x| x == ATOM_UNFAITHFUL_LABEL)
}

async fn decomposes(pool: &PgPool, source: Uuid, target: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
         VALUES (gen_random_uuid(), $1, 'claim', $2, 'claim', 'decomposes_to') RETURNING id",
    )
    .bind(source)
    .bind(target)
    .fetch_one(pool)
    .await
    .expect("decomposes_to edge")
}

/// A `decomposes_to` edge with its tenancy FORCED to `(visibility, owner)`
/// (INSERT then UPDATE, as the fixture's `seed_edge_owned_by`: migration
/// 070's trigger rewrites the tenancy columns on INSERT only). Forcing is what
/// lets one case test the edge predicate and another the paragraph predicate:
/// an edge left to the trigger tracks its endpoints, so either predicate alone
/// would hide it and a mutation deleting the other would pass.
async fn decomposes_owned_by(
    pool: &PgPool,
    source: Uuid,
    target: Uuid,
    visibility: &str,
    owner: Uuid,
) {
    let id = decomposes(pool, source, target).await;
    sqlx::query(
        "UPDATE edges SET visibility = $2, owner_group_id = $3, co_owner_group_id = NULL \
         WHERE id = $1",
    )
    .bind(id)
    .bind(visibility)
    .bind(owner)
    .execute(pool)
    .await
    .expect("privatise the edge");
}

const P1: &str = "The reactor was shut down on Monday after a coolant leak was found in loop B.";
const P2: &str = "Inspectors confirmed the leak was confined to the secondary loop.";
const P_PRIV: &str = "Internal memo: the reactor was never at risk of a meltdown.";

const A_FAITH: &str = "The reactor was shut down on Monday.";
const A_BAD: &str = "The reactor kept running through the week.";
const A_STALE: &str = "A coolant leak was found in loop B.";
const A_NEUTRAL: &str = "The plant employs four hundred people.";
const A_ERR: &str = "The leak was found on Monday.";
const A_MULTI: &str = "The leak was confined to the secondary loop.";
const A_HIDDEN: &str = "The reactor was at risk of a meltdown.";
const A_HIDDEN_EDGE: &str = "The coolant leak was found on Sunday.";
const A_OLD: &str = "The reactor was never shut down.";
const A_WORKFLOW: &str = "Shut the reactor down before draining loop B.";

struct World {
    faith: Uuid,
    bad: Uuid,
    stale: Uuid,
    neutral: Uuid,
    err: Uuid,
    multi: Uuid,
    hidden: Uuid,
    hidden_edge: Uuid,
    old: Uuid,
    workflow: Uuid,
}

async fn seed(pool: &PgPool) -> World {
    let (agent, group) = fixture::seed_agent_with_group(pool, "faithaudit").await;
    let public = |t: &'static str| fixture::seed_public_claim(pool, agent, t);

    let p1 = public(P1).await;
    let p2 = public(P2).await;
    let p_priv = fixture::seed_group_claim(pool, agent, group, P_PRIV).await;
    for p in [p1, p2, p_priv] {
        set_props(pool, p, 2, "Paper").await;
    }
    // A workflow step's level-2 parent: not document ingest output.
    let step = public("Drain loop B after the shutdown.").await;
    set_props(pool, step, 2, "workflow").await;

    let faith = public(A_FAITH).await;
    let bad = public(A_BAD).await;
    let stale = public(A_STALE).await;
    let neutral = public(A_NEUTRAL).await;
    let err = public(A_ERR).await;
    let multi = public(A_MULTI).await;
    let hidden = public(A_HIDDEN).await;
    let hidden_edge = public(A_HIDDEN_EDGE).await;
    let old = public(A_OLD).await;
    let workflow = public(A_WORKFLOW).await;
    for a in [
        faith,
        bad,
        stale,
        neutral,
        err,
        multi,
        hidden,
        hidden_edge,
        old,
    ] {
        set_props(pool, a, 3, "Paper").await;
    }
    set_props(pool, workflow, 3, "workflow").await;

    for a in [faith, bad, stale, neutral, err, multi] {
        decomposes(pool, p1, a).await;
    }
    decomposes(pool, p2, multi).await;
    // A public atom whose only paragraph is group-private.
    // The edge is forced PUBLIC: only the paragraph predicate hides it.
    let world = fixture::world_group(pool).await;
    decomposes_owned_by(pool, p_priv, hidden, "public", world).await;
    // A public atom under a public paragraph through a group-private edge:
    // only the edge predicate hides it.
    decomposes_owned_by(pool, p1, hidden_edge, "group", group).await;
    // Extracted three days ago: outside a one-day window.
    let old_edge = decomposes(pool, p1, old).await;
    sqlx::query("UPDATE edges SET created_at = now() - interval '3 days' WHERE id = $1")
        .bind(old_edge)
        .execute(pool)
        .await
        .expect("age the edge");
    decomposes(pool, step, workflow).await;

    set_labels(pool, faith, &["atom", "generality:1"]).await;
    set_labels(pool, bad, &["atom"]).await;
    // Labelled by an earlier run, but its paragraph entails it.
    set_labels(pool, stale, &["atom", ATOM_UNFAITHFUL_LABEL]).await;

    World {
        faith,
        bad,
        stale,
        neutral,
        err,
        multi,
        hidden,
        hidden_edge,
        old,
        workflow,
    }
}

fn nli() -> PairNli {
    let mut n = PairNli::default();
    n.on(P1, A_FAITH, Some(ENTAIL));
    n.on(P1, A_BAD, Some(CONTRADICT));
    n.on(P1, A_STALE, Some(ENTAIL));
    n.on(P1, A_ERR, None);
    // P1 is neutral on A_MULTI (unlisted); P2 entails it.
    n.on(P2, A_MULTI, Some(ENTAIL));
    // Would be a contradiction, if the audit judged an atom by a paragraph
    // not every reader of the atom can see.
    n.on(P_PRIV, A_HIDDEN, Some(CONTRADICT));
    n.on(P1, A_HIDDEN_EDGE, Some(CONTRADICT));
    n.on(P1, A_OLD, Some(CONTRADICT));
    n.on(
        "Drain loop B after the shutdown.",
        A_WORKFLOW,
        Some(CONTRADICT),
    );
    n
}

fn cfg(apply: bool) -> AuditConfig {
    AuditConfig {
        window: Duration::from_secs(86_400),
        sample: 1_000,
        seed: "2026-11-29".into(),
        apply,
    }
}

fn sorted(mut v: Vec<Uuid>) -> Vec<Uuid> {
    v.sort();
    v
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_audit_labels_unfaithful_atoms_and_reports_the_rate(pool: PgPool) {
    let w = seed(&pool).await;
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let nli = nli();

    // Dry run: reports, writes nothing.
    let dry = audit(&pool, &viewer, &nli, &cfg(false)).await.unwrap();
    assert!(!dry.applied);
    let sampled: Vec<Uuid> = dry.atoms.iter().map(|a| a.atom_id).collect();
    assert_eq!(
        sorted(sampled),
        sorted(vec![
            w.faith,
            w.bad,
            w.stale,
            w.neutral,
            w.err,
            w.multi,
            w.hidden,
            w.hidden_edge
        ]),
        "the out-of-window and workflow atoms are not sampled: {dry:?}"
    );
    let verdict_of = |id: Uuid| dry.atoms.iter().find(|a| a.atom_id == id).unwrap().verdict;
    assert_eq!(verdict_of(w.faith), Verdict::Faithful);
    assert_eq!(verdict_of(w.bad), Verdict::Contradicted);
    assert_eq!(verdict_of(w.stale), Verdict::Faithful);
    assert_eq!(verdict_of(w.neutral), Verdict::Unsupported);
    assert_eq!(verdict_of(w.err), Verdict::Errored);
    assert_eq!(verdict_of(w.multi), Verdict::Faithful, "P2 entails it");
    assert_eq!(
        verdict_of(w.hidden),
        Verdict::Skipped,
        "its only paragraph is private"
    );
    assert_eq!(
        verdict_of(w.hidden_edge),
        Verdict::Skipped,
        "its only edge is private"
    );
    assert_eq!(
        (dry.sampled, dry.judged, dry.faithful, dry.unfaithful),
        (8, 5, 3, 2),
        "{dry:?}"
    );
    assert_eq!(
        (dry.contradicted, dry.unsupported, dry.errored, dry.skipped),
        (1, 1, 1, 2)
    );
    assert_eq!(dry.failure_rate, Some(0.4));
    assert_eq!((dry.nli_calls, dry.nli_errors), (7, 1));
    assert_eq!(sorted(dry.labelled.clone()), sorted(vec![w.bad, w.neutral]));
    assert_eq!(dry.unlabelled, vec![w.stale]);
    assert!(
        !nli.calls.lock().unwrap().iter().any(|(p, _)| p == P_PRIV),
        "the private paragraph is never sent to the NLI"
    );
    assert!(
        !nli.calls
            .lock()
            .unwrap()
            .iter()
            .any(|(_, h)| h == A_HIDDEN_EDGE),
        "a paragraph reached through a private edge is no premise"
    );
    assert!(!has(&labels(&pool, w.bad).await));
    assert!(has(&labels(&pool, w.stale).await));

    // Apply: the unfaithful atoms gain the label with their other labels
    // kept; the stale label comes off; nothing else is touched.
    let run = audit(&pool, &viewer, &nli, &cfg(true)).await.unwrap();
    assert!(run.applied);
    assert_eq!(sorted(run.labelled.clone()), sorted(vec![w.bad, w.neutral]));
    assert_eq!(run.unlabelled, vec![w.stale]);
    assert_eq!(
        labels(&pool, w.bad).await,
        vec!["atom".to_string(), ATOM_UNFAITHFUL_LABEL.to_string()]
    );
    assert!(has(&labels(&pool, w.neutral).await));
    assert_eq!(labels(&pool, w.stale).await, vec!["atom".to_string()]);
    assert_eq!(
        labels(&pool, w.faith).await,
        vec!["atom".to_string(), "generality:1".to_string()]
    );
    for untouched in [w.err, w.multi, w.hidden, w.hidden_edge, w.old, w.workflow] {
        assert!(
            !has(&labels(&pool, untouched).await),
            "{untouched}: errored, faithful, skipped or not sampled"
        );
    }

    // Converged: a second run changes nothing.
    let again = audit(&pool, &viewer, &nli, &cfg(true)).await.unwrap();
    assert!(
        again.labelled.is_empty() && again.unlabelled.is_empty(),
        "{again:?}"
    );
    assert_eq!(again.unfaithful, 2);
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_sample_is_capped_and_reproduced_by_its_seed(pool: PgPool) {
    let w = seed(&pool).await;
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let nli = nli();
    let capped = AuditConfig {
        sample: 3,
        ..cfg(false)
    };
    let first = audit(&pool, &viewer, &nli, &capped).await.unwrap();
    let second = audit(&pool, &viewer, &nli, &capped).await.unwrap();
    assert_eq!(first.sampled, 3);
    let ids = |r: &epigraph_cli::atom_faithfulness::AuditReport| {
        r.atoms.iter().map(|a| a.atom_id).collect::<Vec<_>>()
    };
    assert_eq!(ids(&first), ids(&second), "same seed, same draw");
    let population = [
        w.faith,
        w.bad,
        w.stale,
        w.neutral,
        w.err,
        w.multi,
        w.hidden,
        w.hidden_edge,
    ];
    assert!(ids(&first).iter().all(|id| population.contains(id)));

    // The seed drives the draw: over 8 atoms, 3 at a time, ten seeds do not
    // all draw the same ordered three (a draw that ignored the seed would be
    // the same `ORDER BY id` prefix every day). The ids are random per run,
    // so a correct draw repeats one 3-of-8 sequence ten times with
    // probability about 336^-9.
    let mut draws = std::collections::BTreeSet::new();
    for seed in 0..10 {
        let c = AuditConfig {
            seed: format!("seed-{seed}"),
            ..capped.clone()
        };
        draws.insert(ids(&audit(&pool, &viewer, &nli, &c).await.unwrap()));
    }
    assert!(draws.len() > 1, "ten seeds drew one sample: {draws:?}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn nothing_judged_reports_no_rate(pool: PgPool) {
    seed(&pool).await;
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    // Every pair fails: no atom has a verdict, so there is no rate to report
    // (a rate of 0 would read as a perfect day).
    struct Down;
    #[async_trait]
    impl NliClassifier for Down {
        fn is_active(&self) -> bool {
            true
        }
        async fn classify(&self, _: &str, _: &str) -> Result<NliScores, NliError> {
            Err(NliError::RequestFailed("connection refused".into()))
        }
    }
    let r = audit(&pool, &viewer, &Down, &cfg(true)).await.unwrap();
    assert_eq!((r.judged, r.errored, r.skipped), (0, 6, 2), "{r:?}");
    assert_eq!(r.failure_rate, None);
    assert!(r.labelled.is_empty() && r.unlabelled.is_empty());
}

async fn seal(pool: &PgPool, claim: Uuid, group: Uuid) {
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT (group_id, epoch) DO NOTHING",
    )
    .bind(group)
    .execute(pool)
    .await
    .expect("seed active key epoch");
    sqlx::query("UPDATE claims SET content = $2 WHERE id = $1")
        .bind(claim)
        .bind(format!("[sealed:x{}]", claim.to_string().replace('-', "")))
        .execute(pool)
        .await
        .expect("write the seal sentinel");
    sqlx::query(
        "INSERT INTO claim_encryption (claim_id, group_id, epoch, privacy_tier, \
                                       encrypted_content) \
         VALUES ($1, $2, 0, 'fully_private', ''::bytea)",
    )
    .bind(claim)
    .bind(group)
    .execute(pool)
    .await
    .expect("seal the claim");
}

/// A sealed row's `content` is a sentinel, not text: a sealed atom is not
/// sampled, and a sealed paragraph is no premise (its atom is skipped, and
/// the sentinel never reaches the NLI).
#[sqlx::test(migrations = "../../migrations")]
async fn sealed_rows_are_never_judged(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "faithseal").await;
    let para = fixture::seed_group_claim(&pool, agent, group, P1).await;
    let sealed_para =
        fixture::seed_group_claim(&pool, agent, group, "A paragraph about to be sealed.").await;
    let under_sealed = fixture::seed_group_claim(&pool, agent, group, A_BAD).await;
    let sealed_atom = fixture::seed_group_claim(&pool, agent, group, A_OLD).await;
    let plain_atom = fixture::seed_group_claim(&pool, agent, group, A_NEUTRAL).await;
    for p in [para, sealed_para] {
        set_props(&pool, p, 2, "Paper").await;
    }
    for a in [under_sealed, sealed_atom, plain_atom] {
        set_props(&pool, a, 3, "Paper").await;
    }
    decomposes_owned_by(&pool, sealed_para, under_sealed, "group", group).await;
    decomposes_owned_by(&pool, para, sealed_atom, "group", group).await;
    decomposes_owned_by(&pool, para, plain_atom, "group", group).await;
    seal(&pool, sealed_para, group).await;
    seal(&pool, sealed_atom, group).await;

    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let nli = nli();
    let r = audit(&pool, &viewer, &nli, &cfg(true)).await.unwrap();
    let verdicts: Vec<(Uuid, Verdict)> = r.atoms.iter().map(|a| (a.atom_id, a.verdict)).collect();
    assert_eq!(
        sorted(verdicts.iter().map(|v| v.0).collect()),
        sorted(vec![under_sealed, plain_atom]),
        "the sealed atom is not sampled: {r:?}"
    );
    assert!(verdicts.contains(&(under_sealed, Verdict::Skipped)));
    // The group-private paragraph is in a group atom's audience.
    assert!(verdicts.contains(&(plain_atom, Verdict::Unsupported)));
    assert!(
        nli.calls.lock().unwrap().iter().all(|(p, _)| p == P1),
        "only the unsealed paragraph is a premise"
    );
    assert!(!has(&labels(&pool, under_sealed).await));
    assert!(has(&labels(&pool, plain_atom).await));
}

/// Make a group claim public with its owner group KEPT, as the publicize
/// definers do. The declassify GUC is transaction-local, so the flip runs in
/// one transaction.
async fn publicize_keeping_owner(pool: &PgPool, claim: Uuid) {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('epigraph.allow_declassify', 'yes', true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE claims SET visibility = 'public' WHERE id = $1")
        .bind(claim)
        .execute(&mut *tx)
        .await
        .expect("publicize the claim");
    tx.commit().await.unwrap();
}

const P_GRP: &str = "Group notes: loop B was drained twice before the inspection.";
const P_PUB: &str = "The inspection report was published on Friday.";
const A_PUB_UNDER_GRP: &str = "Loop B was never drained.";
const A_PUB_GRP_EDGE: &str = "The inspection report was never published.";
const A_GRP_CONTROL: &str = "Loop B was drained only once.";

/// A group atom that was later PUBLICIZED keeps its owner group, so the
/// owner-group half of each audience clause matches the group's own rows; only
/// the `a.visibility <> 'public'` guard keeps them out. (Every other public
/// atom in this file is world-owned, which the owner-group half already
/// excludes.) Its group's private paragraph, and a public paragraph reached
/// through its group's private edge, are not in its audience: it is skipped
/// and neither row reaches the NLI. A group atom that stayed private is judged
/// against the same private paragraph, so the skip is the atom's visibility.
///
/// A label the atom gained while it was private (judged by its group's
/// paragraph) comes off once it is public and skipped: it records a verdict
/// its new readers cannot check. An errored atom's label stays (the other
/// tests), a skipped one's does not.
#[sqlx::test(migrations = "../../migrations")]
async fn a_publicized_atom_is_not_judged_by_its_groups_private_rows(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "faithpub").await;
    let world = fixture::world_group(&pool).await;
    let p_grp = fixture::seed_group_claim(&pool, agent, group, P_GRP).await;
    let p_pub = fixture::seed_public_claim(&pool, agent, P_PUB).await;
    for p in [p_grp, p_pub] {
        set_props(&pool, p, 2, "Paper").await;
    }
    let under_grp = fixture::seed_group_claim(&pool, agent, group, A_PUB_UNDER_GRP).await;
    let grp_edge = fixture::seed_group_claim(&pool, agent, group, A_PUB_GRP_EDGE).await;
    let control = fixture::seed_group_claim(&pool, agent, group, A_GRP_CONTROL).await;
    for a in [under_grp, grp_edge, control] {
        set_props(&pool, a, 3, "Paper").await;
    }
    // Labelled by a run that judged it while it was still private.
    set_labels(&pool, under_grp, &["atom", ATOM_UNFAITHFUL_LABEL]).await;
    // Publicized BEFORE the edges are written and forced, so nothing
    // re-derives an edge's tenancy afterwards.
    publicize_keeping_owner(&pool, under_grp).await;
    publicize_keeping_owner(&pool, grp_edge).await;
    let owners: Vec<(String, Uuid)> =
        sqlx::query_as("SELECT visibility, owner_group_id FROM claims WHERE id = ANY($1)")
            .bind(vec![under_grp, grp_edge])
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        owners,
        vec![("public".to_string(), group), ("public".to_string(), group)],
        "publicized with the owner group kept"
    );
    // (a) The group's private paragraph through a PUBLIC edge: only the
    //     paragraph clause's guard hides it.
    decomposes_owned_by(&pool, p_grp, under_grp, "public", world).await;
    // (b) A public paragraph through the group's PRIVATE edge: only the edge
    //     clause's guard hides it.
    decomposes_owned_by(&pool, p_pub, grp_edge, "group", group).await;
    // The control: a group atom under the same private paragraph.
    decomposes_owned_by(&pool, p_grp, control, "group", group).await;

    let mut nli = PairNli::default();
    nli.on(P_GRP, A_PUB_UNDER_GRP, Some(CONTRADICT));
    nli.on(P_PUB, A_PUB_GRP_EDGE, Some(CONTRADICT));
    nli.on(P_GRP, A_GRP_CONTROL, Some(CONTRADICT));
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let r = audit(&pool, &viewer, &nli, &cfg(true)).await.unwrap();

    let verdict_of = |id: Uuid| r.atoms.iter().find(|a| a.atom_id == id).map(|a| a.verdict);
    assert_eq!(verdict_of(under_grp), Some(Verdict::Skipped), "{r:?}");
    assert_eq!(verdict_of(grp_edge), Some(Verdict::Skipped), "{r:?}");
    assert_eq!(verdict_of(control), Some(Verdict::Contradicted), "{r:?}");
    let calls = nli.calls.lock().unwrap().clone();
    assert_eq!(
        calls,
        vec![(P_GRP.to_string(), A_GRP_CONTROL.to_string())],
        "only the private atom is judged by the private paragraph"
    );
    assert_eq!(r.unlabelled, vec![under_grp], "the stale label comes off");
    assert_eq!(r.labelled, vec![control]);
    assert_eq!(labels(&pool, under_grp).await, vec!["atom".to_string()]);
    assert!(!has(&labels(&pool, grp_edge).await));
    assert!(has(&labels(&pool, control).await));
}

/// `--json` on a path that is not a regular file is refused before the
/// database is reached, so `--apply` cannot label atoms and then have nowhere
/// to report them. The database URL here answers nothing.
#[test]
fn a_report_path_that_is_not_a_regular_file_is_refused_before_the_database() {
    let dir = std::env::temp_dir().join(format!("atom_audit_{}", Uuid::new_v4()));
    std::fs::create_dir(&dir).expect("scratch dir");
    let target = dir.join("target.json");
    std::fs::write(&target, "old").expect("target");
    let link = dir.join("link.json");
    std::os::unix::fs::symlink(&target, &link).expect("symlink");
    let run = |json: &std::path::Path| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_atom_faithfulness_audit"))
            .env_clear()
            .env(
                "MAINTENANCE_DATABASE_URL",
                "postgres://nobody@127.0.0.1:1/none",
            )
            .env("DATABASE_URL", "postgres://nobody@127.0.0.1:1/none")
            .env("NLI_SERVICE_URL", "http://127.0.0.1:1")
            .args(["--apply", "--json"])
            .arg(json)
            .current_dir(&dir)
            .output()
            .expect("run the audit");
        assert!(!out.status.success());
        String::from_utf8_lossy(&out.stderr).into_owned()
    };

    for (path, why) in [
        (link.as_path(), "is a symlink"),
        (std::path::Path::new("/dev/null"), "is not a regular file"),
        (dir.as_path(), "is not a regular file"),
        (
            &dir.join("absent/report.json"),
            "cannot create a file beside it",
        ),
    ] {
        let err = run(path);
        assert!(err.contains(why), "{}: {err}", path.display());
    }
    assert_eq!(std::fs::read(&target).expect("read"), b"old");

    // A usable path (a bare name, too) gets as far as the database and leaves
    // nothing behind.
    let err = run(std::path::Path::new("report.json"));
    assert!(!err.contains("--json"), "{err}");
    let mut left: Vec<_> = std::fs::read_dir(&dir)
        .expect("list")
        .map(|e| e.expect("entry").file_name())
        .collect();
    left.sort();
    assert_eq!(left, ["link.json", "target.json"]);
    std::fs::remove_dir_all(&dir).expect("clean up");
}
