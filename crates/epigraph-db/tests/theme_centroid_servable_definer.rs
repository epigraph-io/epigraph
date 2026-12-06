//! Migration 393's per-viewer theme-centroid test,
//! `public.epigraph_theme_centroid_servable(theme, bypass, groups)`, and the
//! shortlist that applies it,
//! `ClaimThemeRepository::find_similar_visible_themes_at_dim` (backlog
//! 408e1f7a).
//!
//! A caller is served a theme's centroid, or anything ranked by it, only when
//! it can read at least one current member and at least half of them. Row
//! security hides the members the caller cannot read, so the half test is a
//! SECURITY DEFINER that answers one bit.
//!
//! Pinned here, every caller-dependent call on an `epigraph_app` session
//! stamped for the caller (`ScopedPool::read_as`):
//!
//! * the catalog shape: SECURITY DEFINER, STABLE, owned by
//!   `epigraph_maintenance`, path `pg_catalog, pg_temp`, no PUBLIC EXECUTE,
//!   EXECUTE for the application role, one boolean out;
//! * the answers at 0, a third, a half, two thirds and all of the members
//!   readable, and for a theme with no member, for an outsider and for the
//!   team that owns the private members;
//! * the arguments cannot widen an application session: an outsider that
//!   names the team's group, or claims bypass, is answered as itself;
//! * on a privileged connection the arguments decide, so the answer agrees
//!   with a scoped viewer's in-query predicate there too;
//! * the shortlist returns exactly the servable themes, per viewer;
//! * the REST split- and distant-candidate reads
//!   (`find_split_candidates`, `find_distant_claims`), which measure members
//!   against the centroid, list exactly the servable themes, per viewer;
//! * 069's `claim_themes` tenancy_exempt row is reviewed and names the
//!   control;
//! * the undo runbook drops the function, restores the row's `PENDING`, is
//!   idempotent, and a re-apply restores the catalog contract.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::{ClaimThemeRepository, ScopedPool, SessionGucMode};
use sqlx::PgPool;
use uuid::Uuid;

const DEFINER: &str = "public.epigraph_theme_centroid_servable(uuid, boolean, uuid[])";

/// Bucket 0 at `query_share` plus `bucket` at 1.0, so each theme sits at its
/// own distance from the query (pure bucket 0, `query_share` 1 and `bucket`
/// 0). Distinct distances keep the ranking exact if the planner reads the
/// centroid HNSW index, whose search can drop rows tied on distance.
fn centroid(bucket: usize, query_share: f32) -> String {
    let mut v = vec![0.0f32; 1536];
    for slot in v.iter_mut().take(96) {
        *slot = query_share;
    }
    for slot in v.iter_mut().skip(bucket * 96).take(96) {
        *slot = 1.0;
    }
    format!(
        "[{}]",
        v.iter()
            .map(|x| x.to_string())
            .collect::<Vec<_>>()
            .join(",")
    )
}

async fn theme(pool: &PgPool, label: &str, bucket: usize) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO claim_themes (label, description, centroid) \
         VALUES ($1, 'seeded by theme_centroid_servable_definer', $2::vector) RETURNING id",
    )
    .bind(label)
    .bind(centroid(bucket, 1.0 - 0.15 * bucket as f32))
    .fetch_one(pool)
    .await
    .expect("insert theme")
}

async fn assign(pool: &PgPool, claim: Uuid, theme: Uuid) {
    sqlx::query("UPDATE claims SET theme_id = $2 WHERE id = $1")
        .bind(claim)
        .bind(theme)
        .execute(pool)
        .await
        .expect("assign theme");
}

struct Corpus {
    team_author: Uuid,
    team: Uuid,
    outsider: Uuid,
    /// (label, theme, what the outsider is answered)
    themes: Vec<(&'static str, Uuid, bool)>,
}

/// Themes with `public` public members and `private` members private to the
/// team, the outsider's expected answer beside each.
async fn seed(pool: &PgPool) -> Corpus {
    let (team_author, team) = fixture::seed_agent_with_group(pool, "408e1f7a-db-team").await;
    let (outsider, _) = fixture::seed_agent_with_group(pool, "408e1f7a-db-outsider").await;
    let mut themes = Vec::new();
    for (i, (label, public, private, outsider_answer)) in [
        ("all-private", 0, 2, false),
        ("a-third", 1, 2, false),
        ("a-half", 1, 1, true),
        ("two-thirds", 2, 1, true),
        ("all-public", 2, 0, true),
        ("no-members", 0, 0, false),
    ]
    .into_iter()
    .enumerate()
    {
        let t = theme(pool, label, i + 1).await;
        for n in 0..public {
            let c =
                fixture::seed_public_claim(pool, team_author, &format!("{label} pub {n}")).await;
            assign(pool, c, t).await;
        }
        for n in 0..private {
            let c =
                fixture::seed_group_claim(pool, team_author, team, &format!("{label} priv {n}"))
                    .await;
            assign(pool, c, t).await;
        }
        themes.push((label, t, outsider_answer));
    }
    Corpus {
        team_author,
        team,
        outsider,
        themes,
    }
}

async fn app_pool(pool: &PgPool) -> ScopedPool {
    let url = fixture::database_url_for(pool).await;
    ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
        .await
        .expect("app-role ScopedPool")
}

/// The definer's answer for every theme, on an app session stamped for
/// `viewer`, called with `(bypass, groups)`.
async fn answers_as(
    scoped: &ScopedPool,
    viewer: &Viewer,
    themes: &[(&'static str, Uuid, bool)],
    bypass: bool,
    groups: &[Uuid],
) -> Vec<(&'static str, bool)> {
    let mut read = scoped.read_as(viewer).await.expect("stamped read");
    let who: String = sqlx::query_scalar("SELECT session_user::text")
        .fetch_one(&mut *read)
        .await
        .expect("session_user");
    assert_eq!(
        who, "epigraph_app",
        "the session must be the application role"
    );
    let mut out = Vec::new();
    for (label, t, _) in themes {
        let got: bool = sqlx::query_scalar(
            "SELECT public.epigraph_theme_centroid_servable($1, $2, $3::uuid[])",
        )
        .bind(t)
        .bind(bypass)
        .bind(groups)
        .fetch_one(&mut *read)
        .await
        .expect("the definer is EXECUTE-able by the app role");
        out.push((*label, got));
    }
    out
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_definer_is_maintenance_owned_pinned_and_executable_by_the_app_role(pool: PgPool) {
    assert_catalog_shape(&pool, "after migrate").await;
}

/// 393's catalog contract. `when` names the state checked.
async fn assert_catalog_shape(pool: &PgPool, when: &str) {
    let (secdef, owner, volatile, config): (bool, String, String, Option<Vec<String>>) =
        sqlx::query_as(
            "SELECT p.prosecdef, pg_get_userbyid(p.proowner)::text, p.provolatile::text, \
                    p.proconfig \
               FROM pg_proc p WHERE p.oid = $1::regprocedure",
        )
        .bind(DEFINER)
        .fetch_one(pool)
        .await
        .expect("the definer exists");
    assert!(secdef, "{when}: {DEFINER} must be SECURITY DEFINER");
    assert_eq!(owner, "epigraph_maintenance", "{when}: {DEFINER} owner");
    assert_eq!(volatile, "s", "{when}: {DEFINER} is STABLE");
    assert_eq!(
        config.unwrap_or_default(),
        vec!["search_path=pg_catalog, pg_temp".to_string()],
        "{when}: {DEFINER} pins the path"
    );
    for (role, expected) in [("public", false), ("epigraph_app", true)] {
        let can: bool =
            sqlx::query_scalar("SELECT has_function_privilege($1, $2::regprocedure, 'EXECUTE')")
                .bind(role)
                .bind(DEFINER)
                .fetch_one(pool)
                .await
                .expect("has_function_privilege");
        assert_eq!(can, expected, "{when}: EXECUTE on {DEFINER} for {role}");
    }
    let result: String = sqlx::query_scalar(
        "SELECT pg_get_function_result($1::regprocedure) || ' / ' \
                || pg_get_function_arguments($1::regprocedure)",
    )
    .bind(DEFINER)
    .fetch_one(pool)
    .await
    .expect("signature");
    assert_eq!(
        result, "boolean / p_theme uuid, p_bypass boolean, p_groups uuid[]",
        "{when}: one boolean out"
    );
}

/// The half rule, per viewer, on the application role; and an outsider's
/// arguments cannot buy it the team's reads.
#[sqlx::test(migrations = "../../migrations")]
async fn the_answer_is_the_half_rule_per_viewer_and_the_arguments_cannot_widen_it(pool: PgPool) {
    let c = seed(&pool).await;
    let scoped = app_pool(&pool).await;
    let outsider = Viewer::resolve(&pool, c.outsider).await.expect("outsider");
    let team = Viewer::resolve(&pool, c.team_author).await.expect("team");
    let outsider_groups = outsider.group_bind().expect("scoped").to_vec();
    let team_groups = team.group_bind().expect("scoped").to_vec();
    assert!(
        team_groups.contains(&c.team) && !outsider_groups.contains(&c.team),
        "CALIBRATION: only the team's viewer holds the team group"
    );

    let want_outsider: Vec<(&str, bool)> = c.themes.iter().map(|(l, _, a)| (*l, *a)).collect();
    assert_eq!(
        answers_as(&scoped, &outsider, &c.themes, false, &outsider_groups).await,
        want_outsider,
        "the outsider is served a centroid only where it reads at least half the members"
    );
    let want_team: Vec<(&str, bool)> = c
        .themes
        .iter()
        .map(|(l, _, _)| (*l, *l != "no-members"))
        .collect();
    assert_eq!(
        answers_as(&scoped, &team, &c.themes, false, &team_groups).await,
        want_team,
        "the team reads every member of every theme with members"
    );

    // The outsider's session names the team's group and claims bypass: the
    // session is stamped with neither, so neither counts.
    let mut widened = outsider_groups.clone();
    widened.push(c.team);
    for bypass in [false, true] {
        assert_eq!(
            answers_as(&scoped, &outsider, &c.themes, bypass, &widened).await,
            want_outsider,
            "bypass={bypass}: an app session's arguments must not widen what it reads"
        );
    }
}

/// On a privileged (here superuser) connection the session reads everything,
/// so the arguments decide: a scoped viewer's binds get the scoped answer, a
/// bypass bind gets every theme with members.
#[sqlx::test(migrations = "../../migrations")]
async fn on_a_privileged_connection_the_viewers_binds_decide(pool: PgPool) {
    let c = seed(&pool).await;
    let outsider = Viewer::resolve(&pool, c.outsider).await.expect("outsider");
    let groups = outsider.group_bind().expect("scoped").to_vec();
    for (label, t, outsider_answer) in &c.themes {
        let scoped: bool = sqlx::query_scalar(
            "SELECT public.epigraph_theme_centroid_servable($1, false, $2::uuid[])",
        )
        .bind(t)
        .bind(&groups)
        .fetch_one(&pool)
        .await
        .expect("definer");
        assert_eq!(scoped, *outsider_answer, "{label}: the outsider's binds");
        let bypass: bool = sqlx::query_scalar(
            "SELECT public.epigraph_theme_centroid_servable($1, true, ARRAY[]::uuid[])",
        )
        .bind(t)
        .fetch_one(&pool)
        .await
        .expect("definer");
        assert_eq!(bypass, *label != "no-members", "{label}: a bypass bind");
    }
}

/// The shortlist the recall theme leg and both diverse paths rank with holds
/// exactly the themes whose centroid the viewer may be served.
#[sqlx::test(migrations = "../../migrations")]
async fn the_shortlist_holds_only_servable_themes(pool: PgPool) {
    let c = seed(&pool).await;
    let scoped = app_pool(&pool).await;
    for (who, agent) in [("outsider", c.outsider), ("team", c.team_author)] {
        let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");
        let mut read = scoped.read_as(&viewer).await.expect("stamped read");
        let got = ClaimThemeRepository::find_similar_visible_themes_at_dim(
            &mut *read,
            &viewer,
            &centroid(0, 1.0),
            50,
            1536,
        )
        .await
        .expect("shortlist");
        let mut got: Vec<Uuid> = got.into_iter().map(|(id, _, _)| id).collect();
        got.sort();
        let mut want: Vec<Uuid> = c
            .themes
            .iter()
            .filter(|(l, _, a)| {
                if who == "team" {
                    *l != "no-members"
                } else {
                    *a
                }
            })
            .map(|(_, t, _)| *t)
            .collect();
        want.sort();
        assert_eq!(got, want, "{who}: the shortlist is the servable themes");
    }
}

/// A 1536-d vector orthogonal to every `centroid` above (alternating signs
/// sum to zero over each 96-wide bucket): cosine distance 1.0, so every
/// embedded member clears any split or distance threshold.
fn far_vec() -> String {
    let v: Vec<&str> = (0..1536)
        .map(|i| if i % 2 == 0 { "1" } else { "-1" })
        .collect();
    format!("[{}]", v.join(","))
}

/// The two REST reads that measure members against a theme's centroid list
/// exactly the themes whose centroid the viewer may be served. With
/// `min_claims` / `min_cluster_size` at 1 and every member far from its
/// centroid, the only thing that can keep a theme with a readable member out
/// is the half rule: the outsider reads one of the "a-third" theme's three
/// members, and must not be told that member's distance to it.
#[sqlx::test(migrations = "../../migrations")]
async fn split_and_distant_candidates_list_only_servable_themes(pool: PgPool) {
    let c = seed(&pool).await;
    let members: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM claims WHERE theme_id = ANY($1::uuid[])")
            .bind(c.themes.iter().map(|(_, t, _)| *t).collect::<Vec<_>>())
            .fetch_all(&pool)
            .await
            .expect("members");
    for m in members {
        fixture::set_claim_embedding(&pool, m, &far_vec()).await;
    }
    let scoped = app_pool(&pool).await;
    for (who, agent) in [("outsider", c.outsider), ("team", c.team_author)] {
        let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");
        let mut want: Vec<&str> = c
            .themes
            .iter()
            .filter(|(l, _, a)| {
                if who == "team" {
                    *l != "no-members"
                } else {
                    *a
                }
            })
            .map(|(l, _, _)| *l)
            .collect();
        want.sort_unstable();

        let mut read = scoped.read_as(&viewer).await.expect("stamped read");
        let who_am_i: String = sqlx::query_scalar("SELECT session_user::text")
            .fetch_one(&mut *read)
            .await
            .expect("session_user");
        assert_eq!(
            who_am_i, "epigraph_app",
            "CALIBRATION: the application role"
        );

        let split = ClaimThemeRepository::find_split_candidates(&mut *read, &viewer, 0.35, 1, 50)
            .await
            .expect("find_split_candidates");
        let mut got: Vec<String> = split.into_iter().map(|r| r.label).collect();
        got.sort_unstable();
        assert_eq!(got, want, "{who}: split candidates are the servable themes");

        let distant = ClaimThemeRepository::find_distant_claims(&mut *read, &viewer, 0.5, 1, 50)
            .await
            .expect("find_distant_claims");
        let mut got: Vec<String> = distant.into_iter().map(|r| r.source_theme).collect();
        got.sort_unstable();
        assert_eq!(
            got, want,
            "{who}: distant-claim themes are the servable themes"
        );
    }
}

/// 069's `claim_themes` row is reviewed and names the control.
#[sqlx::test(migrations = "../../migrations")]
async fn the_claim_themes_exemption_is_reviewed_and_names_its_control(pool: PgPool) {
    let (residual, reviewed_by): (String, String) = sqlx::query_as(
        "SELECT residual, reviewed_by FROM tenancy_exempt WHERE table_name = 'claim_themes'",
    )
    .fetch_one(&pool)
    .await
    .expect("the claim_themes row");
    assert_ne!(reviewed_by, "PENDING", "393 reviews the claim_themes row");
    assert!(
        residual.contains("epigraph_theme_centroid_servable") && residual.contains("STILL"),
        "the residual names the control and what is still learned: {residual}"
    );
}

/// The undo runbook drops the definer and restores the row, and a second run
/// changes nothing; 393 re-applies afterwards with its full contract.
#[sqlx::test(migrations = "../../migrations")]
async fn the_undo_drops_the_definer_restores_the_row_and_is_idempotent(pool: PgPool) {
    const UNDO: &str = include_str!("../../../docs/runbooks/393-undo.sql");
    let exists = || {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, bool>("SELECT to_regprocedure($1) IS NOT NULL")
                .bind(DEFINER)
                .fetch_one(&pool)
                .await
                .expect("regprocedure")
        }
    };
    let reviewed_by = || {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, String>(
                "SELECT reviewed_by FROM tenancy_exempt WHERE table_name = 'claim_themes'",
            )
            .fetch_one(&pool)
            .await
            .expect("reviewed_by")
        }
    };
    assert!(exists().await, "CALIBRATION: 393 is applied");
    for run in 1..=2 {
        sqlx::raw_sql(UNDO)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("undo run {run}: {e}"));
        assert!(!exists().await, "run {run}: 393's definer is gone");
        assert_eq!(
            reviewed_by().await,
            "PENDING",
            "run {run}: 069's row is restored"
        );
    }
    sqlx::raw_sql(include_str!(
        "../../../migrations/393_theme_centroid_served_per_viewer.sql"
    ))
    .execute(&pool)
    .await
    .expect("393 re-applies after the undo");
    assert!(exists().await, "393 re-applied");
    assert_ne!(reviewed_by().await, "PENDING", "393 re-applied the review");
    assert_catalog_shape(&pool, "after undo and re-apply").await;
}
