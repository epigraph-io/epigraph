//! Integration tests for canonical-client bootstrap.
//!
//! Verifies:
//! 1. Initial run creates the three named clients with correct scopes.
//! 2. Re-running is a no-op for the existing rows (idempotent).
//! 3. The scope-set invariants hold in the database (admin ⊇ wo ⊃ ro).

use std::collections::HashSet;

use sqlx::PgPool;

use epigraph_cli::bootstrap::{bootstrap_canonical_clients, ClientOutcome};

const LEGAL_NAME: &str = "Bootstrap Test Co.";
const LEGAL_EMAIL: &str = "ops@bootstrap-test.example";

#[sqlx::test(migrations = "../../migrations")]
async fn first_run_creates_three_clients(pool: PgPool) {
    let outcomes = bootstrap_canonical_clients(&pool, LEGAL_NAME, LEGAL_EMAIL, None)
        .await
        .expect("bootstrap");

    assert_eq!(outcomes.len(), 3);
    for o in &outcomes {
        match o {
            ClientOutcome::Created { name, .. } => {
                assert!(
                    matches!(*name, "epigraph-admin" | "epigraph-ro" | "epigraph-wo"),
                    "unexpected created name {name}"
                );
            }
            ClientOutcome::Existing { name, .. } => {
                panic!("first run should not see existing client {name}");
            }
        }
    }

    let count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM oauth_clients WHERE client_name IN ('epigraph-admin','epigraph-ro','epigraph-wo')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count.0, 3);
}

#[sqlx::test(migrations = "../../migrations")]
async fn second_run_is_idempotent(pool: PgPool) {
    bootstrap_canonical_clients(&pool, LEGAL_NAME, LEGAL_EMAIL, None)
        .await
        .expect("bootstrap 1");

    let outcomes = bootstrap_canonical_clients(&pool, "Other Org", "other@example.com", None)
        .await
        .expect("bootstrap 2");

    assert_eq!(outcomes.len(), 3);
    for o in &outcomes {
        assert!(
            matches!(o, ClientOutcome::Existing { .. }),
            "second run must report Existing, got {o:?}"
        );
        // Nothing drifted, so nothing was rewritten — the reconcile is a no-op
        // on an already-current row and must not churn `updated_at`.
        assert!(
            matches!(
                o,
                ClientOutcome::Existing {
                    scopes_reconciled: false,
                    ..
                }
            ),
            "an unchanged row must not report a reconcile, got {o:?}"
        );
    }

    // Still exactly three rows.
    let count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM oauth_clients WHERE client_name IN ('epigraph-admin','epigraph-ro','epigraph-wo')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count.0, 3);
}

#[sqlx::test(migrations = "../../migrations")]
async fn scope_invariants_hold_in_db(pool: PgPool) {
    bootstrap_canonical_clients(&pool, LEGAL_NAME, LEGAL_EMAIL, None)
        .await
        .expect("bootstrap");

    let scopes_for_name = |name: &'static str| {
        let pool = pool.clone();
        async move {
            let row: (Vec<String>,) =
                sqlx::query_as("SELECT granted_scopes FROM oauth_clients WHERE client_name = $1")
                    .bind(name)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            row.0.into_iter().collect::<HashSet<String>>()
        }
    };

    let admin = scopes_for_name("epigraph-admin").await;
    let wo = scopes_for_name("epigraph-wo").await;
    let ro = scopes_for_name("epigraph-ro").await;

    assert!(ro.is_subset(&wo), "ro must be subset of wo");
    assert!(wo.is_subset(&admin), "wo must be subset of admin");
    assert!(
        admin.contains("claims:admin"),
        "admin must include claims:admin"
    );
    assert!(
        !wo.contains("claims:admin"),
        "wo must NOT include claims:admin"
    );
    assert!(
        !ro.contains("claims:write"),
        "ro must NOT include claims:write"
    );
}

/// Bootstrap must be CONVERGENT, not merely idempotent.
///
/// It used to look a canonical client up by name and `continue` on a hit,
/// never touching scopes. PR-02 adds `groups:write` to the write roles and
/// `groups:admin` to admin, and `POST /api/v1/groups` and both member routes now
/// REQUIRE them — so on any already-bootstrapped instance the canonical clients
/// keep their old arrays and 403, including `epigraph-admin`, with no migration
/// or backfill in the release able to fix it. Re-running this binary is the
/// operator-facing repair, so it has to converge.
#[sqlx::test(migrations = "../../migrations")]
async fn a_drifted_canonical_client_is_reconciled(pool: PgPool) {
    bootstrap_canonical_clients(&pool, LEGAL_NAME, LEGAL_EMAIL, None)
        .await
        .expect("bootstrap 1");

    // Simulate the pre-PR-02 instance: the row exists, but without the scopes
    // this release started requiring.
    let narrowed = vec!["claims:read".to_string()];
    sqlx::query(
        "UPDATE oauth_clients SET allowed_scopes = $1, granted_scopes = $1 \
         WHERE client_name = 'epigraph-admin'",
    )
    .bind(&narrowed)
    .execute(&pool)
    .await
    .expect("narrow scopes");

    let outcomes = bootstrap_canonical_clients(&pool, LEGAL_NAME, LEGAL_EMAIL, None)
        .await
        .expect("bootstrap 2");

    let admin = outcomes
        .iter()
        .find(|o| match o {
            ClientOutcome::Existing { name, .. } | ClientOutcome::Created { name, .. } => {
                *name == "epigraph-admin"
            }
        })
        .expect("epigraph-admin in outcomes");
    assert!(
        matches!(
            admin,
            ClientOutcome::Existing {
                scopes_reconciled: true,
                ..
            }
        ),
        "the drifted row must report a reconcile, got {admin:?}"
    );

    let (allowed, granted): (Vec<String>, Vec<String>) = sqlx::query_as(
        "SELECT allowed_scopes, granted_scopes FROM oauth_clients \
         WHERE client_name = 'epigraph-admin'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();

    let canonical = epigraph_core::canonical_scopes::scopes_for("epigraph-admin")
        .expect("canonical name resolves");
    let expected: HashSet<&str> = canonical.iter().map(String::as_str).collect();
    assert_eq!(
        allowed.iter().map(String::as_str).collect::<HashSet<_>>(),
        expected
    );
    assert_eq!(
        granted.iter().map(String::as_str).collect::<HashSet<_>>(),
        expected
    );

    // The routes PR-02 gated are specifically reachable again.
    assert!(granted.iter().any(|s| s == "groups:write"));
    assert!(granted.iter().any(|s| s == "groups:admin"));
}

/// One `oauth_clients` row with the given name, type, status and scopes.
/// Returns its id.
async fn seed_client(
    pool: &PgPool,
    name: &str,
    client_type: &str,
    status: &str,
    scopes: &[&str],
) -> uuid::Uuid {
    let scopes: Vec<String> = scopes.iter().map(|s| (*s).to_string()).collect();
    sqlx::query_scalar(
        "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, legal_entity_name, legal_contact_email) \
         VALUES ('seeded_' || gen_random_uuid()::text, $1, $2, $3, $3, $4, 'Seed', 's@seed.example') \
         RETURNING id",
    )
    .bind(name)
    .bind(client_type)
    .bind(&scopes)
    .bind(status)
    .fetch_one(pool)
    .await
    .expect("seed client")
}

/// Every `oauth_clients` row, whole, by id: equal snapshots mean no write.
async fn clients_snapshot(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar("SELECT to_jsonb(c)::text FROM oauth_clients c ORDER BY id")
        .fetch_all(pool)
        .await
        .expect("snapshot")
}

/// Bootstrap refuses, names every string in `needles`, and writes nothing.
async fn assert_refused_untouched(pool: &PgPool, needles: &[&str]) {
    let before = clients_snapshot(pool).await;
    let err = match bootstrap_canonical_clients(pool, LEGAL_NAME, LEGAL_EMAIL, None).await {
        Ok(o) => panic!("bootstrap must refuse, got {o:?}"),
        Err(e) => format!("{e:#}"),
    };
    for n in needles {
        assert!(err.contains(n), "the refusal names {n:?}: {err}");
    }
    assert_eq!(
        clients_snapshot(pool).await,
        before,
        "a refusal writes nothing"
    );
}

/// A canonical name held by one row that is not an approved service client
/// (another client type, or a registration still pending) is not a canonical
/// client: bootstrap refuses, names the row, and writes nothing for ANY of the
/// three names.
#[sqlx::test(migrations = "../../migrations")]
async fn a_name_held_by_a_non_canonical_row_is_refused(pool: PgPool) {
    // The LAST canonical name, so the two before it would have been written
    // by a run that decides name by name.
    for (client_type, status) in [("human", "active"), ("service", "pending")] {
        let id = seed_client(&pool, "epigraph-wo", client_type, status, &["claims:read"]).await;
        assert_refused_untouched(&pool, &["epigraph-wo", &id.to_string(), "revoke-client"]).await;
        sqlx::query("DELETE FROM oauth_clients WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .expect("clear");
    }

    // CALIBRATION: with the name free the same call provisions all three.
    let outcomes = bootstrap_canonical_clients(&pool, LEGAL_NAME, LEGAL_EMAIL, None)
        .await
        .expect("bootstrap");
    assert!(outcomes
        .iter()
        .all(|o| matches!(o, ClientOutcome::Created { .. })));
}

/// A second live row under a canonical name makes the name ambiguous: the run
/// refuses, naming both rows, and neither changes. Once the extra row is
/// revoked the canonical one reconciles by its id, and the revoked row keeps
/// its scopes.
#[sqlx::test(migrations = "../../migrations")]
async fn an_ambiguous_name_is_refused_and_a_revoked_row_is_left_alone(pool: PgPool) {
    bootstrap_canonical_clients(&pool, LEGAL_NAME, LEGAL_EMAIL, None)
        .await
        .expect("bootstrap 1");
    let canonical: uuid::Uuid =
        sqlx::query_scalar("SELECT id FROM oauth_clients WHERE client_name = 'epigraph-admin'")
            .fetch_one(&pool)
            .await
            .unwrap();
    // Drifted, so a run that went ahead would have something to write.
    sqlx::query(
        "UPDATE oauth_clients SET allowed_scopes = '{claims:read}', \
                granted_scopes = '{claims:read}' WHERE id = $1",
    )
    .bind(canonical)
    .execute(&pool)
    .await
    .unwrap();

    for (client_type, status) in [
        ("human", "active"),
        ("service", "active"),
        ("human", "suspended"),
    ] {
        let extra = seed_client(
            &pool,
            "epigraph-admin",
            client_type,
            status,
            &["claims:read"],
        )
        .await;
        assert_refused_untouched(
            &pool,
            &[
                "epigraph-admin",
                &canonical.to_string(),
                &extra.to_string(),
                "revoke-client",
            ],
        )
        .await;
        sqlx::query("UPDATE oauth_clients SET status = 'revoked' WHERE id = $1")
            .bind(extra)
            .execute(&pool)
            .await
            .unwrap();
    }

    let outcomes = bootstrap_canonical_clients(&pool, LEGAL_NAME, LEGAL_EMAIL, None)
        .await
        .expect("bootstrap 2");
    assert!(
        matches!(
            &outcomes[0],
            ClientOutcome::Existing {
                name: "epigraph-admin",
                scopes_reconciled: true,
                ..
            }
        ),
        "{outcomes:?}"
    );
    let wide: Vec<uuid::Uuid> = sqlx::query_scalar(
        "SELECT id FROM oauth_clients WHERE client_name = 'epigraph-admin' \
            AND 'claims:admin' = ANY(granted_scopes || allowed_scopes)",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(wide, vec![canonical], "only the canonical row reconciles");
}

/// A canonical client an operator revoked stays as it was: no scope write, no
/// replacement credential, and the other names still provision.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revoked_canonical_client_is_reported_and_not_rewritten(pool: PgPool) {
    let revoked = seed_client(&pool, "epigraph-ro", "service", "revoked", &["claims:read"]).await;
    let outcomes = bootstrap_canonical_clients(&pool, LEGAL_NAME, LEGAL_EMAIL, None)
        .await
        .expect("bootstrap");
    assert!(
        matches!(
            &outcomes[1],
            ClientOutcome::Existing {
                name: "epigraph-ro",
                scopes_reconciled: false,
                ..
            }
        ),
        "{outcomes:?}"
    );
    let rows: Vec<(uuid::Uuid, Vec<String>)> = sqlx::query_as(
        "SELECT id, granted_scopes FROM oauth_clients WHERE client_name = 'epigraph-ro'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows, vec![(revoked, vec!["claims:read".to_string()])]);
}

/// The three clients are provisioned together or not at all: when a later
/// client cannot be written, no earlier one is left behind without the caller
/// ever having been given its secret. The re-run then creates all three.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failure_on_a_later_client_leaves_no_client_behind(pool: PgPool) {
    sqlx::raw_sql(
        "CREATE FUNCTION public.refuse_wo() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN RAISE EXCEPTION 'injected failure'; END $$; \
         CREATE TRIGGER refuse_wo BEFORE INSERT ON public.oauth_clients FOR EACH ROW \
         WHEN (NEW.client_name = 'epigraph-wo') EXECUTE FUNCTION public.refuse_wo()",
    )
    .execute(&pool)
    .await
    .expect("inject");
    let err = bootstrap_canonical_clients(&pool, LEGAL_NAME, LEGAL_EMAIL, None)
        .await
        .expect_err("the third client cannot be written");
    assert!(format!("{err:#}").contains("injected failure"), "{err:#}");
    assert_eq!(
        clients_snapshot(&pool).await,
        Vec::<String>::new(),
        "a client whose secret was never returned is not stored"
    );

    sqlx::raw_sql("DROP TRIGGER refuse_wo ON public.oauth_clients")
        .execute(&pool)
        .await
        .expect("clear");
    let outcomes = bootstrap_canonical_clients(&pool, LEGAL_NAME, LEGAL_EMAIL, None)
        .await
        .expect("re-run");
    assert!(
        outcomes
            .iter()
            .all(|o| matches!(o, ClientOutcome::Created { .. })),
        "{outcomes:?}"
    );
}
