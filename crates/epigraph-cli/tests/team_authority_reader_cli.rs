//! `epigraph-operator register-team-authority-reader` /
//! `revoke-team-authority-reader` (migration 431), driven through the real
//! binary against a `#[sqlx::test]` database migrated 001 -> head, on the
//! dedicated maintenance DSN variable only.
//!
//! * a dry run writes nothing (no row, no audit row);
//! * `--apply` registers the client's agent, once (a re-run is
//!   ALREADY-REGISTERED), with one `platform.` audit row;
//! * an ineligible client (a human client) is refused and nothing is written;
//! * revoke is final, reports ALREADY-REVOKED on a second run and
//!   NOT-REGISTERED (exit 1) for a client never registered.

mod viewer_fixture;

use sqlx::PgPool;
use std::process::Command;
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-operator");
const DSN_ENV: &str = "EPIGRAPH_OPERATOR_MAINTENANCE_DSN";

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Run {
    fn show(&self) -> String {
        format!(
            "exit={}\n--- stdout\n{}\n--- stderr\n{}",
            self.code, self.stdout, self.stderr
        )
    }
}

async fn run_op(pool: &PgPool, args: &[&str]) -> Run {
    let url = fixture::database_url_for(pool).await;
    let out = Command::new(BIN)
        .args(args)
        .env("RUST_LOG", "warn")
        .env_remove("DATABASE_URL")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .env_remove("EPIGRAPH_OPERATOR_LINK_ENFORCEMENT")
        .env(DSN_ENV, url)
        .output()
        .expect("spawn epigraph-operator");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

async fn client_for(pool: &PgPool, agent: Uuid, client_type: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, status, \
                                    agent_id, legal_entity_name, legal_contact_email) \
         VALUES ($1, 'team authority cli client', $2, ARRAY['groups:authority'], 'active', $3, \
                 'Fixture Org', 'fixture@example.invalid') RETURNING id",
    )
    .bind(format!("team-authority-cli-{}", Uuid::new_v4()))
    .bind(client_type)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("client")
}

/// `(registry rows for the client, live ones, platform audit rows for the agent)`.
async fn state(pool: &PgPool, client: Uuid, agent: Uuid) -> (i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM team_authority_readers WHERE client_id = $1), \
                (SELECT count(*) FROM team_authority_readers \
                  WHERE client_id = $1 AND revoked_at IS NULL), \
                (SELECT count(*) FROM security_events \
                  WHERE event_type LIKE 'platform.team_authority_reader_%' AND agent_id = $2)",
    )
    .bind(client)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("registry state")
}

#[sqlx::test(migrations = "../../migrations")]
async fn register_and_revoke_a_team_authority_reader(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "resolver").await;
    let client = client_for(&pool, agent, "service").await;
    let client_s = client.to_string();
    let args = [
        "register-team-authority-reader",
        "--client",
        client_s.as_str(),
        "--reason",
        "the host resolver checks item writers",
    ];

    let dry = run_op(&pool, &args).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        dry.stdout.contains("WOULD BE REGISTERED\t"),
        "{}",
        dry.show()
    );
    assert!(dry.stdout.contains("DRY RUN"), "{}", dry.show());
    assert_eq!(
        state(&pool, client, agent).await,
        (0, 0, 0),
        "a dry run writes nothing"
    );

    let mut apply = args.to_vec();
    apply.push("--apply");
    let applied = run_op(&pool, &apply).await;
    assert_eq!(applied.code, 0, "{}", applied.show());
    for fragment in [
        "REGISTERED\t".to_string(),
        format!("client={client}"),
        format!("agent={agent}"),
    ] {
        assert!(
            applied.stdout.contains(&fragment),
            "{fragment}: {}",
            applied.show()
        );
    }
    assert!(!applied.stdout.contains("WOULD BE"), "{}", applied.show());
    assert_eq!(state(&pool, client, agent).await, (1, 1, 1));

    let again = run_op(&pool, &apply).await;
    assert_eq!(again.code, 0, "{}", again.show());
    assert!(
        again.stdout.contains("ALREADY-REGISTERED\t"),
        "{}",
        again.show()
    );
    assert_eq!(
        state(&pool, client, agent).await,
        (1, 1, 1),
        "a re-run adds nothing"
    );

    let revoke_args = [
        "revoke-team-authority-reader",
        "--client",
        client_s.as_str(),
        "--reason",
        "resolver retired",
    ];
    let dry = run_op(&pool, &revoke_args).await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(dry.stdout.contains("WOULD BE REVOKED\t"), "{}", dry.show());
    assert_eq!(
        state(&pool, client, agent).await,
        (1, 1, 1),
        "a dry revoke writes nothing"
    );

    let mut revoke_apply = revoke_args.to_vec();
    revoke_apply.push("--apply");
    let revoked = run_op(&pool, &revoke_apply).await;
    assert_eq!(revoked.code, 0, "{}", revoked.show());
    assert!(
        revoked.stdout.contains("REVOKED\tclient="),
        "{}",
        revoked.show()
    );
    assert_eq!(state(&pool, client, agent).await, (1, 0, 2));

    let twice = run_op(&pool, &revoke_apply).await;
    assert_eq!(twice.code, 0, "{}", twice.show());
    assert!(
        twice.stdout.contains("ALREADY-REVOKED\t"),
        "{}",
        twice.show()
    );

    let revive = run_op(&pool, &apply).await;
    assert_ne!(
        revive.code,
        0,
        "a revoked registration is not revived: {}",
        revive.show()
    );
    assert_eq!(state(&pool, client, agent).await, (1, 0, 2));
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_ineligible_or_unknown_client_is_not_reported_as_done(pool: PgPool) {
    let (human, _) = fixture::seed_agent_with_group(&pool, "human-client").await;
    let human_client = client_for(&pool, human, "human").await;
    let human_s = human_client.to_string();
    let refused = run_op(
        &pool,
        &[
            "register-team-authority-reader",
            "--client",
            human_s.as_str(),
            "--reason",
            "not a service client",
            "--apply",
        ],
    )
    .await;
    assert_ne!(refused.code, 0, "{}", refused.show());
    assert!(
        refused.stderr.contains("only a service client"),
        "the refusal says why: {}",
        refused.show()
    );
    assert_eq!(state(&pool, human_client, human).await, (0, 0, 0));

    let unknown = Uuid::new_v4().to_string();
    let missing = run_op(
        &pool,
        &[
            "revoke-team-authority-reader",
            "--client",
            unknown.as_str(),
            "--reason",
            "typo",
            "--apply",
        ],
    )
    .await;
    assert_eq!(missing.code, 1, "{}", missing.show());
    assert!(
        missing.stdout.contains("NOT-REGISTERED\t"),
        "{}",
        missing.show()
    );
}
