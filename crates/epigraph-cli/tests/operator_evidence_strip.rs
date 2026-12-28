//! `epigraph-operator strip-evidence-passages` and `verify-evidence-strip`
//! (backlog a27d2afa), driven through the real binary on the maintenance DSN
//! against a `#[sqlx::test]` database migrated 001 -> head.
//!
//! Migration 349's guards refuse the old rows this verb exists for, so the
//! seeding disables its two triggers and re-arms them: the strip itself runs
//! under both, as on a live database.

mod viewer_fixture;

use epigraph_cli::operator::evidence_strip::{is_withheld, WITHHELD_PATTERN};
use epigraph_crypto::{AgentSigner, SignatureVerifier, SignedEntity};
use serde_json::json;
use sqlx::PgPool;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-operator");
const DSN_ENV: &str = "EPIGRAPH_OPERATOR_MAINTENANCE_DSN";
const PASSAGE: &str = "Publisher's own prose, it's verbatim";
const CLOSED: &str = "10.5555/closed.1";
const OPEN: &str = "10.5555/open.1";
const PRIVATE: &str = "10.5555/private.1";
const GONE: &str = "10.5555/rekeyed.1";
const GROUP_TITLE: &str = "A Title Only The Group Reads";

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

/// Run the binary. A strip that names no `--marker-signer` names every agent
/// here: what most tests are about is not who is named. [`run_as_given`] adds
/// nothing.
async fn run_op(pool: &PgPool, args: &[&str]) -> Run {
    let args = naming_every_agent(pool, args).await;
    run_as_given(pool, &args.iter().map(String::as_str).collect::<Vec<_>>()).await
}

async fn naming_every_agent(pool: &PgPool, args: &[&str]) -> Vec<String> {
    let mut args: Vec<String> = args.iter().map(ToString::to_string).collect();
    if args[0] == "strip-evidence-passages" && !args.iter().any(|a| a == "--marker-signer") {
        let agents: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM agents ORDER BY id")
            .fetch_all(pool)
            .await
            .expect("agents");
        for agent in agents {
            args.extend(["--marker-signer".to_string(), agent.to_string()]);
        }
    }
    args
}

async fn run_as_given(pool: &PgPool, args: &[&str]) -> Run {
    let url = fixture::database_url_for(pool).await;
    let out = Command::new(BIN)
        .args(args)
        .env("RUST_LOG", "warn")
        .env_remove("DATABASE_URL")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .env(DSN_ENV, &url)
        .output()
        .expect("spawn epigraph-operator");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// The digest a dry run printed.
fn digest(dry: &Run) -> String {
    dry.stdout
        .split("--confirm-strip ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_else(|| panic!("no digest: {}", dry.show()))
        .to_string()
}

/// The options that say what an apply takes: the dry run needs the same.
const SCOPE: [&str; 4] = [
    "--bare-signer",
    "--marker-signer",
    "--batch-size",
    "--max-batches",
];

/// `args`, an applied run, with the digest of a dry run taken now.
async fn confirm(pool: &PgPool, args: &[&str]) -> Vec<String> {
    confirm_as_given(pool, naming_every_agent(pool, args).await).await
}

/// `args`, an applied run, with the digest of a dry run of the same scope.
async fn confirm_as_given(pool: &PgPool, mut args: Vec<String>) -> Vec<String> {
    let mut dry = vec!["strip-evidence-passages"];
    for pair in args.windows(2) {
        if SCOPE.contains(&pair[0].as_str()) {
            dry.extend(pair.iter().map(String::as_str));
        }
    }
    let digest = digest(&run_as_given(pool, &dry).await);
    args.extend(["--confirm-strip".to_string(), digest]);
    args
}

/// Apply what a dry run taken now shows.
async fn apply_op(pool: &PgPool, args: &[&str]) -> Run {
    let args = confirm(pool, args).await;
    run_op(pool, &args.iter().map(String::as_str).collect::<Vec<_>>()).await
}

fn scratch() -> PathBuf {
    let d = std::env::temp_dir().join(format!("operator-evidence-strip-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&d).expect("scratch dir");
    d
}

fn s(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

/// The server signer: an agent holding a real Ed25519 key, and its key file.
async fn signer(pool: &PgPool, dir: &Path, seed: u8) -> (Uuid, AgentSigner, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let key = AgentSigner::from_bytes(&[seed; 32]).expect("key");
    let agent: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (public_key, agent_type, key_kind) \
         VALUES ($1, 'system', 'ed25519') RETURNING id",
    )
    .bind(key.public_key().to_vec())
    .fetch_one(pool)
    .await
    .expect("signer agent");
    let file = dir.join(format!("key-{seed}"));
    std::fs::write(&file, format!("{}\n", hex::encode([seed; 32]))).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    (agent, key, file)
}

async fn paper(pool: &PgPool, doi: &str, title: &str, licence: Option<&str>, group: Option<Uuid>) {
    sqlx::query(
        "INSERT INTO papers (doi, title, licence, visibility, owner_group_id) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(doi)
    .bind(title)
    .bind(licence)
    .bind(if group.is_some() { "group" } else { "public" })
    .bind(group.unwrap_or_else(Uuid::nil))
    .execute(pool)
    .await
    .expect("paper");
}

/// An old literature row on `claim`, signed by `by`, with a stored vector.
async fn old_row(
    pool: &PgPool,
    claim: Uuid,
    by: (Uuid, &AgentSigner),
    doi: &str,
    target: &str,
    body: &str,
) -> Uuid {
    let hash = blake3::hash(body.as_bytes());
    sqlx::query_scalar(
        "INSERT INTO evidence (claim_id, evidence_type, content_hash, raw_content, signature, \
                               signer_id, properties, embedding) \
         VALUES ($1, 'reference', $2, $3, $4, $5, $6, \
                 (SELECT array_agg(0.5)::vector FROM generate_series(1, 1536))) RETURNING id",
    )
    .bind(claim)
    .bind(hash.as_bytes().to_vec())
    .bind(body)
    .bind(
        by.1.sign_entity(SignedEntity::Evidence, hash.as_bytes())
            .to_vec(),
    )
    .bind(by.0)
    .bind(json!({"type": "literature", "doi": doi, "extraction_target": target}))
    .fetch_one(pool)
    .await
    .expect("old evidence row")
}

fn marker(title: &str, doi: &str) -> String {
    format!("Source: {title} (DOI: {doi}). Passage: '{PASSAGE}'")
}

async fn guard(pool: &PgPool, verb: &str) {
    for name in ["insert", "update"] {
        sqlx::query(&format!(
            "ALTER TABLE evidence {verb} TRIGGER evidence_passage_licence_{name}"
        ))
        .execute(pool)
        .await
        .expect("evidence licence guard");
    }
}

/// Everything about an evidence row the strip must not touch.
async fn frame(pool: &PgPool, id: Uuid) -> serde_json::Value {
    sqlx::query_scalar(
        "SELECT to_jsonb(ev) - ARRAY['raw_content','content_hash','signature','signer_id', \
                                     'embedding','embedding_3072'] \
           FROM evidence ev WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("row")
}

/// The whole row.
async fn whole(pool: &PgPool, id: Uuid) -> serde_json::Value {
    sqlx::query_scalar("SELECT to_jsonb(ev) FROM evidence ev WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("row")
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_unlicensed_passage_becomes_a_signed_locator_and_nothing_else_changes(pool: PgPool) {
    let dir = scratch();
    let (server, server_key, key_file) = signer(&pool, &dir, 41).await;
    let (cli, cli_key, _) = signer(&pool, &dir, 42).await;
    let by_cli = (cli, &cli_key);
    let (agent, group) = fixture::seed_agent_with_group(&pool, "strip").await;
    let public = fixture::seed_public_claim(&pool, agent, "strip: a public claim").await;
    let private = fixture::seed_group_claim(&pool, agent, group, "strip: a group claim").await;
    let asserted = fixture::seed_public_claim(&pool, agent, "strip: asserted elsewhere").await;

    paper(&pool, CLOSED, "Closed", Some("CC-BY-NC-4.0"), None).await;
    // Stored under another spelling than its rows' DOI.
    paper(
        &pool,
        &format!("https://doi.org/{OPEN}"),
        "Open",
        Some("CC-BY-4.0"),
        None,
    )
    .await;
    paper(
        &pool,
        PRIVATE,
        GROUP_TITLE,
        Some("CC-BY-NC-ND-2.0"),
        Some(group),
    )
    .await;
    // GONE has no paper row; the paper asserting the claim is licensed.
    paper(&pool, "10.5555/new-key.1", "Rekeyed", Some("CC0"), None).await;
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         SELECT id, 'paper', $1, 'claim', 'asserts' FROM papers WHERE doi = '10.5555/new-key.1'",
    )
    .bind(asserted)
    .execute(&pool)
    .await
    .expect("asserts");

    guard(&pool, "DISABLE").await;
    let row = |claim, doi, target, body: String| {
        let pool = &pool;
        async move { old_row(pool, claim, by_cli, doi, target, &body).await }
    };
    let bare = || PASSAGE.to_string();
    // (row, the body it must become)
    let hash = blake3::hash(PASSAGE.as_bytes()).to_hex();
    let nv = "source_verifiable: false";
    let stripped = [
        (
            row(public, CLOSED, "level_3", marker("As (Cited)", CLOSED)).await,
            format!(
                "Source: As (Cited) (DOI: {CLOSED}). Locator: level_3, {nv}. Passage BLAKE3: \
                 {hash}. Passage not retained (licence: CC-BY-NC-4.0)."
            ),
        ),
        (
            row(public, CLOSED, "Page 7", bare()).await,
            format!(
                "Source: Closed (DOI: {CLOSED}). Locator: page 7, {nv}. Passage BLAKE3: {hash}. \
                 Passage not retained (licence: CC-BY-NC-4.0)."
            ),
        ),
        // A public row may not carry what a group's paper row says.
        (
            row(public, PRIVATE, "Full document", bare()).await,
            format!(
                "Source: title not recorded (DOI: {PRIVATE}). Locator: full document, {nv}. \
                 Passage BLAKE3: {hash}. Passage not retained (licence unknown)."
            ),
        ),
        // The group's own row may.
        (
            row(private, PRIVATE, "Full document", bare()).await,
            format!(
                "Source: {GROUP_TITLE} (DOI: {PRIVATE}). Locator: full document, {nv}. Passage \
                 BLAKE3: {hash}. Passage not retained (licence: CC-BY-NC-ND-2.0)."
            ),
        ),
        (
            row(public, GONE, "level_2", marker("Orphan", GONE)).await,
            format!(
                "Source: Orphan (DOI: {GONE}). Locator: level_2, {nv}. Passage BLAKE3: {hash}. \
                 Passage not retained (licence unknown)."
            ),
        ),
    ];
    let mut left = vec![
        row(public, OPEN, "level_3", marker("Open", OPEN)).await,
        row(public, OPEN, "Page 1", bare()).await,
        row(asserted, GONE, "level_3", marker("Rekeyed", GONE)).await,
        row(public, CLOSED, "Section 3.2", bare()).await,
        row(
            public,
            CLOSED,
            "level_3",
            format!("Source: Cut (DOI: {CLOSED}). Passage: 'cut"),
        )
        .await,
    ];
    let mismatched = row(public, CLOSED, "Page 9", bare()).await;
    sqlx::query("UPDATE evidence SET content_hash = decode(repeat('ab', 32), 'hex') WHERE id = $1")
        .bind(mismatched)
        .execute(&pool)
        .await
        .unwrap();
    left.push(mismatched);
    let sealed = row(public, CLOSED, "Page 8", bare()).await;
    sqlx::query("INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 1, 'active')")
        .bind(group)
        .execute(&pool)
        .await
        .expect("epoch");
    sqlx::query(
        "INSERT INTO evidence_encryption (evidence_id, group_id, epoch, privacy_tier, \
                                          encrypted_content) \
         VALUES ($1, $2, 1, 'fully_private', ''::bytea)",
    )
    .bind(sealed)
    .bind(group)
    .execute(&pool)
    .await
    .expect("seal");
    left.push(sealed);
    let figure = row(public, CLOSED, "Page 5", "aW1hZ2U=".to_string()).await;
    sqlx::query(
        "UPDATE evidence SET evidence_type = 'figure', \
                properties = properties || '{\"type\": \"figure\"}' WHERE id = $1",
    )
    .bind(figure)
    .execute(&pool)
    .await
    .expect("figure row");
    left.push(figure);
    guard(&pool, "ENABLE").await;
    // A vector in an evidence space (migration 449) on every row to strip, and
    // on the figure row, which keeps its own.
    let mut with_vector: Vec<Uuid> = stripped.iter().map(|(id, _)| *id).collect();
    with_vector.push(figure);
    let attached = sqlx::query(
        "INSERT INTO evidence_embeddings (evidence_id, space_id, vector) \
         SELECT e.id, s.id, array_fill(0.5::real, ARRAY[s.dimension])::vector \
           FROM unnest($1::uuid[]) AS e(id) \
           JOIN embedding_spaces s ON s.id = '7275ad55-8832-471a-a56d-3ffe62e04846'",
    )
    .bind(&with_vector)
    .execute(&pool)
    .await
    .expect("evidence vectors")
    .rows_affected();
    assert_eq!(
        attached, 6,
        "CALIBRATION: five rows to strip and the figure"
    );

    let mut frames = Vec::new();
    for (id, _) in &stripped {
        frames.push(frame(&pool, *id).await);
    }
    let mut left_before = Vec::new();
    for id in &left {
        left_before.push(whole(&pool, *id).await);
    }
    let claims = || async {
        sqlx::query_scalar::<_, serde_json::Value>(
            "SELECT jsonb_agg(to_jsonb(c) ORDER BY c.id) FROM claims c",
        )
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let claims_before = claims().await;

    let (server_arg, cli_arg) = (server.to_string(), cli.to_string());
    let dry = run_op(
        &pool,
        &["strip-evidence-passages", "--bare-signer", &cli_arg],
    )
    .await;
    assert_eq!(dry.code, 0, "{}", dry.show());
    let first_body: String = sqlx::query_scalar("SELECT raw_content FROM evidence WHERE id = $1")
        .bind(stripped[0].0)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(first_body.contains(PASSAGE), "a dry run writes nothing");
    let census = |n: u32| format!("to_strip: {n}\n");
    assert!(dry.stdout.contains(&census(5)), "{}", dry.show());
    assert!(dry.stdout.contains(&format!("{cli}: 5")), "{}", dry.show());

    let manifest = dir.join("strip.jsonl");
    let apply = |signer: &str, count: &str| {
        [
            "strip-evidence-passages",
            "--apply",
            "--expect-count",
            count,
            "--manifest-out",
            s(&manifest),
            "--reason",
            "test",
            "--signing-key-file",
            s(&key_file),
            "--signer",
            signer,
            "--bare-signer",
            &cli_arg,
            "--batch-size",
            "2",
        ]
        .map(str::to_string)
        .to_vec()
    };
    let refuse = |args: Vec<String>| {
        let pool = &pool;
        async move {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            apply_op(pool, &args).await
        }
    };
    let wrong_agent = refuse(apply(&cli_arg, "5")).await;
    assert_eq!(wrong_agent.code, 1, "{}", wrong_agent.show());
    assert!(
        wrong_agent.stderr.contains("not one the database admits"),
        "{}",
        wrong_agent.show()
    );
    let wrong_count = refuse(apply(&server_arg, "4")).await;
    assert_eq!(wrong_count.code, 1, "{}", wrong_count.show());
    assert!(
        wrong_count.stderr.contains("--expect-count 4"),
        "{}",
        wrong_count.show()
    );
    assert!(!manifest.exists(), "a refused run leaves no manifest");

    let done = refuse(apply(&server_arg, "5")).await;
    assert_eq!(done.code, 0, "{}", done.show());
    let secret = hex::encode([41u8; 32]);
    assert!(!done.show().contains(&secret), "the key is never printed");

    for ((id, want), before) in stripped.iter().zip(&frames) {
        type Row = (String, Vec<u8>, Vec<u8>, Uuid, bool);
        let (body, stored, sig, signer_id, vector): Row = sqlx::query_as(
            "SELECT raw_content, content_hash, signature, signer_id, embedding IS NOT NULL \
               FROM evidence WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(&body, want);
        let h = *blake3::hash(want.as_bytes()).as_bytes();
        assert_eq!(stored, h);
        assert_eq!(signer_id, server);
        assert!(!vector, "the vector of the removed text is cleared");
        assert!(
            SignatureVerifier::verify_entity(
                &server_key.public_key(),
                SignedEntity::Evidence,
                &h,
                &<[u8; 64]>::try_from(sig.as_slice()).unwrap()
            )
            .unwrap()
            .is_some(),
            "signed by the server"
        );
        assert_eq!(&frame(&pool, *id).await, before);
    }
    for (id, before) in left.iter().zip(&left_before) {
        assert_eq!(
            &whole(&pool, *id).await,
            before,
            "a row left alone is untouched"
        );
    }
    assert_eq!(claims().await, claims_before, "no claim changes");
    let vectors: Vec<Uuid> = sqlx::query_scalar("SELECT evidence_id FROM evidence_embeddings")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(
        vectors,
        [figure],
        "the evidence-space vectors of the removed text are deleted, and no other"
    );

    // Hashes only, and the replaced signature.
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&manifest).unwrap().permissions()
        ) & 0o777,
        0o600
    );
    let text = std::fs::read_to_string(&manifest).unwrap();
    for private in [
        PASSAGE,
        "Publisher",
        GROUP_TITLE,
        "As (Cited)",
        secret.as_str(),
    ] {
        assert!(!text.contains(private), "{private:?} in the manifest");
    }
    let old = marker("As (Cited)", CLOSED);
    let old_hash = blake3::hash(old.as_bytes());
    let line = text
        .lines()
        .find(|l| l.contains(&stripped[0].0.to_string()))
        .expect("the row's line");
    for recorded in [
        old_hash.to_hex().to_string(),
        hash.to_string(),
        cli.to_string(),
        hex::encode(cli_key.sign_entity(SignedEntity::Evidence, old_hash.as_bytes())),
    ] {
        assert!(line.contains(&recorded), "{recorded} not in {line}");
    }

    let verify = ["verify-evidence-strip", "--manifest", s(&manifest)];
    let ok = run_op(&pool, &verify).await;
    // Every recorded row verifies, but four rows this verb leaves alone still
    // hold an unlicensed passage: not the exit code of a finished job.
    assert_eq!(ok.code, 4, "{}", ok.show());
    let holding = "STILL HOLDING text no licence is shown to permit: 4\n";
    for out in [&dry, &ok] {
        assert!(out.stdout.contains(holding), "{}", out.show());
        assert!(
            out.stdout
                .contains(&format!("BLAKE3: 1 (e.g. {mismatched})")),
            "{}",
            out.show()
        );
    }
    assert!(
        ok.stdout.contains("5 recorded row(s): 5 verify"),
        "{}",
        ok.show()
    );
    assert!(ok.stdout.contains(&census(0)), "{}", ok.show());

    // Another key's signature over the right hash does not pass.
    sqlx::query("UPDATE evidence SET signature = $2 WHERE id = $1")
        .bind(stripped[1].0)
        .bind(
            cli_key
                .sign_entity(
                    SignedEntity::Evidence,
                    blake3::hash(stripped[1].1.as_bytes()).as_bytes(),
                )
                .to_vec(),
        )
        .execute(&pool)
        .await
        .unwrap();
    let bad = run_op(&pool, &verify).await;
    assert_eq!(bad.code, 3, "{}", bad.show());
    assert!(
        bad.stdout.contains(&format!("FAILED {}", stripped[1].0)),
        "{}",
        bad.show()
    );
}

/// `--max-batches` stops early with what it committed recorded; a verification
/// is not clean until a second run takes the rest.
#[sqlx::test(migrations = "../../migrations")]
async fn a_run_stopped_early_is_finished_by_the_next(pool: PgPool) {
    let dir = scratch();
    let (server, _, key_file) = signer(&pool, &dir, 43).await;
    let (cli, cli_key, _) = signer(&pool, &dir, 44).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "strip-batches").await;
    let claim = fixture::seed_public_claim(&pool, agent, "strip: batches").await;
    guard(&pool, "DISABLE").await;
    for n in 0..5 {
        let body = format!("{PASSAGE} {n}");
        old_row(&pool, claim, (cli, &cli_key), CLOSED, "Page 1", &body).await;
    }
    guard(&pool, "ENABLE").await;
    let (server, cli) = (server.to_string(), cli.to_string());
    for (n, extra, stripped, clean) in [
        ("5", vec!["--max-batches", "1"], 2, false),
        ("3", vec![], 3, true),
    ] {
        let manifest = dir.join(format!("strip-{n}.jsonl"));
        let mut args = vec![
            "strip-evidence-passages",
            "--apply",
            "--expect-count",
            n,
            "--manifest-out",
            s(&manifest),
            "--reason",
            "test",
            "--signing-key-file",
            s(&key_file),
            "--signer",
            &server,
            "--bare-signer",
            &cli,
            "--batch-size",
            "2",
        ];
        args.extend(extra);
        let r = apply_op(&pool, &args).await;
        assert_eq!(r.code, 0, "{}", r.show());
        assert!(
            r.stdout.contains(&format!("APPLIED: {stripped} row(s)")),
            "{}",
            r.show()
        );
        let v = run_op(
            &pool,
            &["verify-evidence-strip", "--manifest", s(&manifest)],
        )
        .await;
        assert_eq!(v.code, if clean { 0 } else { 3 }, "{}", v.show());
        assert!(
            v.stdout.contains(&format!("{stripped} verify")),
            "{}",
            v.show()
        );
    }
    let runs: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'evidence.passage_strip'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(runs, 2, "one audit row per run");
}

/// A DOI-less document's rows name `unknown`, the key several works were once
/// merged under. The merged row answers for none of them: the works asserting
/// the claim do, and anything they do not settle keeps its passage.
#[sqlx::test(migrations = "../../migrations")]
async fn a_placeholder_doi_is_answered_by_the_works_asserting_the_claim(pool: PgPool) {
    let dir = scratch();
    let (cli, cli_key, _) = signer(&pool, &dir, 45).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "strip-placeholder").await;
    paper(&pool, "unknown", "Merged", None, None).await;
    // (works asserting the claim: key, licence, still asserted), stripped?
    let work = |n: u32| format!("urn:epigraph:doc:split-w{n}-0011223344556677");
    type Works = Vec<(String, Option<&'static str>, bool)>;
    let cases: Vec<(&str, Works, bool)> = vec![
        ("licensed", vec![(work(1), Some("CC-BY-4.0"), true)], false),
        (
            "one of two licensed",
            vec![
                (work(2), Some("CC-BY-NC-4.0"), true),
                (work(3), Some("CC0"), true),
            ],
            false,
        ),
        (
            "licensed, no longer asserting",
            vec![
                (work(4), Some("CC-BY-NC-4.0"), true),
                (work(5), Some("CC0"), false),
            ],
            false,
        ),
        ("no licence recorded", vec![(work(6), None, true)], false),
        (
            "still on the merged row too",
            vec![
                (work(7), Some("CC-BY-NC-4.0"), true),
                ("unknown".to_string(), None, true),
            ],
            false,
        ),
        ("asserted by no paper", vec![], false),
        (
            "every work closed",
            vec![(work(8), Some("CC-BY-NC-4.0"), true)],
            true,
        ),
    ];
    guard(&pool, "DISABLE").await;
    for (name, works, _) in &cases {
        let claim = fixture::seed_public_claim(&pool, agent, &format!("strip: {name}")).await;
        for (key, licence, current) in works {
            if key != "unknown" {
                paper(&pool, key, name, *licence, None).await;
            }
            sqlx::query(
                "INSERT INTO edges (source_id, source_type, target_id, target_type, \
                                    relationship, valid_from, valid_to) \
                 SELECT id, 'paper', $1, 'claim', 'asserts', now() - interval '2 days', \
                        CASE WHEN $3 THEN NULL ELSE now() - interval '1 day' END \
                   FROM papers WHERE doi = $2",
            )
            .bind(claim)
            .bind(key)
            .bind(current)
            .execute(&pool)
            .await
            .expect("asserts");
        }
        old_row(
            &pool,
            claim,
            (cli, &cli_key),
            "unknown",
            "level_3",
            &marker(name, "unknown"),
        )
        .await;
    }
    guard(&pool, "ENABLE").await;
    let dry = run_op(&pool, &["strip-evidence-passages"]).await;
    let stripped = cases.iter().filter(|(_, _, strip)| *strip).count();
    assert!(
        dry.stdout.contains(&format!("to_strip: {stripped}\n")),
        "{}",
        dry.show()
    );
    for line in [
        "a paper asserting its claim permits retention: 3\n",
        "the papers asserting its claim do not settle its licence: 3 (e.g. ",
    ] {
        assert!(dry.stdout.contains(line), "{line:?}: {}", dry.show());
    }
}

/// The strip calls a body "already without a passage" exactly when the live
/// database guard admits it for an unlicensed DOI: a looser reading here would
/// report a passage as gone, a stricter one would strip a locator.
#[sqlx::test(migrations = "../../migrations")]
async fn a_body_is_withheld_exactly_when_the_database_guard_says_so(pool: PgPool) {
    let dir = scratch();
    let (cli, cli_key, _) = signer(&pool, &dir, 46).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "strip-parity").await;
    let claim = fixture::seed_public_claim(&pool, agent, "strip: parity").await;
    let h = "a".repeat(64);
    let d = CLOSED;
    let tail = "Passage not retained (licence unknown).";
    let good = format!("Source: T (DOI: {d}). Locator: level_3. Passage BLAKE3: {h}. {tail}");
    // (body, holds no passage)
    let corpus = [
        (good.clone(), true),
        (
            good.replace("licence unknown", "licence: CC-BY-NC-4.0"),
            true,
        ),
        (
            good.replace("Source: T", "Source: two\nlines (a) \u{e9}"),
            true,
        ),
        (good.replace("licence unknown", "licence: a\nb"), true),
        // Prose where the pattern has none.
        (
            format!("Source: C. Passage BLAKE3: {h} {PASSAGE}. {tail}"),
            false,
        ),
        (format!("Source: C. Passage BLAKE3: {h}. {tail}"), false),
        (
            good.replace(". Passage not", &format!(". {PASSAGE}. Passage not")),
            false,
        ),
        (good.replace(" (DOI: ", " (doi: "), false),
        (good.replace("Locator: ", "At: "), false),
        (format!("{good} {PASSAGE}"), false),
        (format!("{good}\n"), false),
        (format!("\n{good}"), false),
        (good.replace(&h, &"A".repeat(64)), false),
        (good.replace(&h, &"a".repeat(63)), false),
        (good.replace(&h, &"a".repeat(65)), false),
        (good.replace("licence unknown", "licence: "), false),
        (
            good.replace("Source: T", "Source: T. Passage: 'kept'"),
            false,
        ),
        (PASSAGE.to_string(), false),
    ];
    for (body, holds_none) in &corpus {
        assert_eq!(is_withheld(body), *holds_none, "Rust: {body:?}");
        let hash = blake3::hash(body.as_bytes());
        let admitted = sqlx::query(
            "INSERT INTO evidence (claim_id, evidence_type, content_hash, raw_content, \
                                   signature, signer_id, properties) \
             VALUES ($1, 'reference', $2, $3, $4, $5, $6)",
        )
        .bind(claim)
        .bind(hash.as_bytes().to_vec())
        .bind(body)
        .bind(
            cli_key
                .sign_entity(SignedEntity::Evidence, hash.as_bytes())
                .to_vec(),
        )
        .bind(cli)
        .bind(json!({"type": "literature", "doi": d, "extraction_target": "level_3"}))
        .execute(&pool)
        .await;
        match admitted {
            Ok(_) => assert!(holds_none, "the guard admits {body:?}"),
            Err(e) => {
                assert!(e.to_string().contains("EVP01"), "{e}");
                assert!(!holds_none, "the guard refuses {body:?}");
            }
        }
    }
    let source: String = sqlx::query_scalar(
        "SELECT prosrc FROM pg_proc \
          WHERE oid = 'public.epigraph_evidence_passage_licence_guard()'::regprocedure",
    )
    .fetch_one(&pool)
    .await
    .expect("the guard");
    // The migration splits the literal over two lines.
    let joined: String = source.split('\'').map(str::trim_start).collect();
    let squeezed = |t: &str| t.split_whitespace().collect::<String>();
    assert!(
        squeezed(&joined).contains(&squeezed(WITHHELD_PATTERN)),
        "WITHHELD_PATTERN is no longer the guard's"
    );
}

/// Nothing in a bare body says whether it is the source's text or a client's
/// own note, so only the signers the operator names lose theirs.
#[sqlx::test(migrations = "../../migrations")]
async fn a_bare_body_is_stripped_only_from_a_signer_the_operator_names(pool: PgPool) {
    let dir = scratch();
    let (server, _, key_file) = signer(&pool, &dir, 47).await;
    let (cli, cli_key, _) = signer(&pool, &dir, 48).await;
    let (client, client_key, _) = signer(&pool, &dir, 49).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "strip-bare").await;
    let claim = fixture::seed_public_claim(&pool, agent, "strip: bare").await;
    paper(&pool, CLOSED, "Closed", Some("CC-BY-NC-4.0"), None).await;
    guard(&pool, "DISABLE").await;
    let ours = old_row(&pool, claim, (cli, &cli_key), CLOSED, "Page 1", PASSAGE).await;
    let note = old_row(
        &pool,
        claim,
        (client, &client_key),
        CLOSED,
        "Page 1",
        "my own reading of figure 2",
    )
    .await;
    guard(&pool, "ENABLE").await;
    let note_before = whole(&pool, note).await;

    let dry = run_op(&pool, &["strip-evidence-passages"]).await;
    for line in [
        "to_strip: 0\n".to_string(),
        format!("{cli} [NOT NAMED, left alone]: 1 (e.g. {ours}); 0 not provably its own\n"),
        format!("{client} [NOT NAMED, left alone]: 1 (e.g. {note}); 0 not provably its own\n"),
    ] {
        assert!(dry.stdout.contains(&line), "{line:?}: {}", dry.show());
    }

    let manifest = dir.join("bare.jsonl");
    let done = apply_op(
        &pool,
        &[
            "strip-evidence-passages",
            "--apply",
            "--expect-count",
            "1",
            "--manifest-out",
            s(&manifest),
            "--reason",
            "test",
            "--signing-key-file",
            s(&key_file),
            "--signer",
            &server.to_string(),
            "--bare-signer",
            &cli.to_string(),
        ],
    )
    .await;
    assert_eq!(done.code, 0, "{}", done.show());
    assert!(!whole(&pool, ours).await["raw_content"]
        .as_str()
        .unwrap()
        .contains(PASSAGE));
    assert_eq!(whole(&pool, note).await, note_before);
    // The note is still unsettled, and the verification says so.
    let verify = run_op(
        &pool,
        &["verify-evidence-strip", "--manifest", s(&manifest)],
    )
    .await;
    assert_eq!(verify.code, 4, "{}", verify.show());
    assert!(
        verify
            .stdout
            .contains(&format!("NOT accounted for: 1 (e.g. {note}). ")),
        "{}",
        verify.show()
    );
    let hash = |body: &str| blake3::hash(body.as_bytes()).to_hex().to_string();
    let read = hash("my own reading of figure 2");
    let printed = format!("\n  {note}  {read}  a bare Page/Full document body");
    assert!(verify.stdout.contains(&printed), "{}", verify.show());
    // Accepting another row or another text accounts for nothing; naming the
    // note as it is does.
    let accept = dir.join("accepted.tsv");
    let mut verify = vec!["verify-evidence-strip", "--manifest", s(&manifest)];
    verify.extend(["--accept-held", s(&accept)]);
    for (id, text, code, line) in [
        (
            ours,
            &read,
            4,
            "0 of those row(s); 1 accepted row(s) are not",
        ),
        (note, &hash(PASSAGE), 4, "0 of those row(s); 1 accepted row"),
        (
            note,
            &read,
            0,
            "1 of those row(s); 0 accepted row(s) are not",
        ),
    ] {
        std::fs::write(&accept, format!("{id}\t{text}\tthe client's own note\n")).unwrap();
        let v = run_op(&pool, &verify).await;
        assert_eq!(v.code, code, "{}", v.show());
        assert!(v.stdout.contains(line), "{line:?}: {}", v.show());
    }
    // The text accepted, replaced by the source's own, is accepted no more.
    guard(&pool, "DISABLE").await;
    rewrite(&pool, note, &client_key, PASSAGE).await;
    let v = run_op(&pool, &verify).await;
    assert_eq!(v.code, 4, "{}", v.show());
    let printed = format!("\n  {note}  {}  ", hash(PASSAGE));
    assert!(v.stdout.contains(&printed), "{}", v.show());
    rewrite(&pool, note, &client_key, "my own reading of figure 2").await;
    guard(&pool, "ENABLE").await;
    assert_eq!(run_op(&pool, &verify).await.code, 0);
    // A row that does not verify is never accepted away.
    sqlx::query("UPDATE evidence SET signature = decode(repeat('00', 64), 'hex') WHERE id = $1")
        .bind(ours)
        .execute(&pool)
        .await
        .unwrap();
    std::fs::write(
        &accept,
        format!("{ours}\t{read}\tfine\n{note}\t{read}\tits own note\n"),
    )
    .unwrap();
    let v = run_op(&pool, &verify).await;
    assert_eq!(v.code, 3, "{}", v.show());
}

/// Start an applied run, wait until it is blocked by `holder`'s session, run
/// `meanwhile`, let go, and return the run.
async fn run_op_blocked_by(
    pool: &PgPool,
    args: &[&str],
    holder: sqlx::Transaction<'_, sqlx::Postgres>,
    meanwhile: impl std::future::Future<Output = ()>,
) -> Run {
    run_op_blocked_then(pool, args, holder, meanwhile, &[]).await
}

/// [`run_op_blocked_by`], the holder running `then` before it commits.
async fn run_op_blocked_then(
    pool: &PgPool,
    args: &[&str],
    mut holder: sqlx::Transaction<'_, sqlx::Postgres>,
    meanwhile: impl std::future::Future<Output = ()>,
    then: &[&str],
) -> Run {
    let url = fixture::database_url_for(pool).await;
    let mut child = Command::new(BIN)
        .args(args)
        .env("RUST_LOG", "warn")
        .env_remove("DATABASE_URL")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .env(DSN_ENV, &url)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn epigraph-operator");
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *holder)
        .await
        .unwrap();
    let mut blocked = false;
    for _ in 0..600 {
        blocked = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                             WHERE $1 = ANY (pg_blocking_pids(pid)))",
        )
        .bind(pid)
        .fetch_one(pool)
        .await
        .unwrap();
        if blocked || child.try_wait().unwrap().is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    meanwhile.await;
    for sql in then {
        sqlx::query(sql)
            .execute(&mut *holder)
            .await
            .expect("the act is not the victim of a deadlock");
    }
    holder.commit().await.unwrap();
    let out = child.wait_with_output().unwrap();
    let run = Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    };
    assert!(blocked, "the run never waited: {}", run.show());
    run
}

async fn licence(db: impl sqlx::PgExecutor<'_>, doi: &str, licence: &str) {
    sqlx::query("UPDATE papers SET licence = $2 WHERE doi = $1")
        .bind(doi)
        .bind(licence)
        .execute(db)
        .await
        .expect("set the licence");
}

/// Two marker rows, the first (in id order) of CLOSED and the second of OPEN,
/// and the arguments of an applied run of `count` rows, one row to a batch.
async fn two_rows(pool: &PgPool, dir: &Path, seed: u8) -> (Uuid, Uuid, Vec<String>) {
    let (server, _, key_file) = signer(pool, dir, seed).await;
    let (cli, cli_key, _) = signer(pool, dir, seed + 1).await;
    let (agent, _) = fixture::seed_agent_with_group(pool, "strip-race").await;
    let claim = fixture::seed_public_claim(pool, agent, "strip: race").await;
    paper(pool, CLOSED, "Closed", Some("CC-BY-NC-4.0"), None).await;
    paper(pool, OPEN, "Open", Some("CC-BY-4.0"), None).await;
    guard(pool, "DISABLE").await;
    let mut ids = Vec::new();
    for (n, doi) in [(1u128, CLOSED), (2, OPEN)] {
        let body = marker("T", doi);
        let id = old_row(pool, claim, (cli, &cli_key), doi, "level_3", &body).await;
        let ordered = Uuid::from_u128(n);
        sqlx::query("UPDATE evidence SET id = $2 WHERE id = $1")
            .bind(id)
            .bind(ordered)
            .execute(pool)
            .await
            .expect("an id in order");
        ids.push(ordered);
    }
    guard(pool, "ENABLE").await;
    let args = [
        "strip-evidence-passages",
        "--apply",
        "--expect-count",
        "1",
        "--manifest-out",
        s(&dir.join("race.jsonl")),
        "--reason",
        "test",
        "--signing-key-file",
        s(&key_file),
        "--signer",
        &server.to_string(),
        "--batch-size",
        "1",
        "--lock-timeout",
        "60s",
    ]
    .map(str::to_string)
    .to_vec();
    (ids[0], ids[1], args)
}

/// A licence recorded while a batch waits for its rows keeps the passage: so
/// does one still uncommitted when the batch comes to rely on its paper.
#[sqlx::test(migrations = "../../migrations")]
async fn a_licence_recorded_while_a_run_waits_is_honoured(pool: PgPool) {
    let dir = scratch();
    let (closed, _, args) = two_rows(&pool, &dir, 50).await;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let args = confirm(&pool, &args).await;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let before = whole(&pool, closed).await;

    // Committed while the batch waits for the evidence row.
    let mut holder = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM evidence WHERE id = $1 FOR UPDATE")
        .bind(closed)
        .execute(&mut *holder)
        .await
        .unwrap();
    let done = run_op_blocked_by(&pool, &args, holder, licence(&pool, CLOSED, "CC-BY-4.0")).await;
    assert_eq!(done.code, 0, "{}", done.show());
    assert!(done.stdout.contains("APPLIED: 0 row(s)"), "{}", done.show());
    assert_eq!(whole(&pool, closed).await, before);

    // Written but not committed when the batch reads the papers.
    licence(&pool, CLOSED, "CC-BY-NC-4.0").await;
    std::fs::remove_file(dir.join("race.jsonl")).unwrap();
    let mut holder = pool.begin().await.unwrap();
    licence(&mut *holder, CLOSED, "CC0").await;
    let done = run_op_blocked_by(&pool, &args, holder, async {}).await;
    assert_eq!(done.code, 0, "{}", done.show());
    assert!(done.stdout.contains("APPLIED: 0 row(s)"), "{}", done.show());
    assert_eq!(whole(&pool, closed).await, before);
}

/// The confirmed count is of the census's rows: one that becomes strippable
/// while the run is going is left for the next run.
#[sqlx::test(migrations = "../../migrations")]
async fn a_row_that_becomes_strippable_mid_run_waits_for_the_next(pool: PgPool) {
    let dir = scratch();
    let (closed, open, args) = two_rows(&pool, &dir, 52).await;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let args = confirm(&pool, &args).await;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let open_before = whole(&pool, open).await;
    let mut holder = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM evidence WHERE id = $1 FOR UPDATE")
        .bind(closed)
        .execute(&mut *holder)
        .await
        .unwrap();
    // The first batch waits; the second batch's row loses its licence.
    let done = run_op_blocked_by(&pool, &args, holder, licence(&pool, OPEN, "CC-BY-NC-4.0")).await;
    assert_eq!(done.code, 0, "{}", done.show());
    assert!(done.stdout.contains("APPLIED: 1 row(s)"), "{}", done.show());
    assert!(
        done.stdout.contains("1 row(s) became strippable"),
        "{}",
        done.show()
    );
    assert_eq!(whole(&pool, open).await, open_before, "beyond the count");
    let dry = run_op(&pool, &["strip-evidence-passages"]).await;
    assert!(dry.stdout.contains("to_strip: 1\n"), "{}", dry.show());
}

/// Any client could have written either old shape, so a row is stripped only
/// when its old signature proves its signer; the dry run says why one does not.
#[sqlx::test(migrations = "../../migrations")]
async fn a_row_whose_old_signature_proves_nothing_is_held(pool: PgPool) {
    let dir = scratch();
    let (cli, cli_key, _) = signer(&pool, &dir, 54).await;
    let (_, other_key, _) = signer(&pool, &dir, 55).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "strip-signed").await;
    let claim = fixture::seed_public_claim(&pool, agent, "strip: signed").await;
    guard(&pool, "DISABLE").await;
    let body = marker("T", CLOSED);
    old_row(&pool, claim, (cli, &cli_key), CLOSED, "level_1", &body).await;
    let forged = old_row(&pool, claim, (cli, &other_key), CLOSED, "level_2", &body).await;
    let forged_bare = old_row(&pool, claim, (cli, &other_key), CLOSED, "Page 2", PASSAGE).await;
    let unsigned = old_row(&pool, claim, (cli, &cli_key), CLOSED, "level_3", &body).await;
    sqlx::query("UPDATE evidence SET signature = NULL, signer_id = NULL WHERE id = $1")
        .bind(unsigned)
        .execute(&pool)
        .await
        .expect("an unsigned row");
    guard(&pool, "ENABLE").await;
    let dry = run_op(&pool, &["strip-evidence-passages"]).await;
    for line in [
        "to_strip: 1\n".to_string(),
        "permit: 3\n".to_string(),
        format!("signed under no key of that agent: 1 (e.g. {forged})\n"),
        format!("its signer's: unsigned: 1 (e.g. {unsigned})\n"),
        format!("1 (e.g. {forged_bare}); 1 not provably its own\n"),
    ] {
        assert!(dry.stdout.contains(&line), "{line:?}: {}", dry.show());
    }
}

/// A marker row goes only when the operator names its signer: a proven row of
/// any other is held and counted, a named signer's unproven one stays held, and
/// an apply takes only the named set the dry run was given.
#[sqlx::test(migrations = "../../migrations")]
async fn a_marker_body_is_stripped_only_from_a_signer_the_operator_names(pool: PgPool) {
    let dir = scratch();
    let (server, _, key_file) = signer(&pool, &dir, 106).await;
    let (named, named_key, _) = signer(&pool, &dir, 107).await;
    let (other, other_key, _) = signer(&pool, &dir, 108).await;
    let (forged, _, _) = signer(&pool, &dir, 109).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "strip-marker-signer").await;
    let claim = fixture::seed_public_claim(&pool, agent, "strip: marker signer").await;
    paper(&pool, CLOSED, "Closed", Some("CC-BY-NC-4.0"), None).await;
    guard(&pool, "DISABLE").await;
    let body = marker("T", CLOSED);
    // The unnamed signer's row is the first in id order.
    for (n, by, key) in [
        (1u128, other, &other_key),
        (2, forged, &other_key),
        (3, named, &named_key),
        (4, named, &named_key),
    ] {
        let id = old_row(&pool, claim, (by, key), CLOSED, "level_1", &body).await;
        sqlx::query("UPDATE evidence SET id = $2 WHERE id = $1")
            .bind(id)
            .bind(Uuid::from_u128(n))
            .execute(&pool)
            .await
            .expect("an id in order");
    }
    guard(&pool, "ENABLE").await;
    let row = |n: u128| whole(&pool, Uuid::from_u128(n));
    let before = [row(1).await, row(2).await, row(3).await, row(4).await];
    let unnamed = |rows: &str| format!("whose signer --marker-signer does not name: {rows}");
    let no_key = format!("no key of that agent: 1 (e.g. {})", Uuid::from_u128(2));

    let (server, named) = (server.to_string(), named.to_string());
    let (other, forged) = (other.to_string(), forged.to_string());
    let strip = "strip-evidence-passages";
    // Who is named, how many rows go, how many proven ones of others are held.
    for (scope, takes, held) in [
        (vec![], 0, Some("3 (e.g. ")),
        (vec!["--bare-signer", named.as_str()], 0, Some("3 (e.g. ")),
        (
            vec!["--marker-signer", forged.as_str()],
            0,
            Some("3 (e.g. "),
        ),
        (vec!["--marker-signer", named.as_str()], 2, Some("1 (e.g. ")),
        (
            vec!["--marker-signer", &named, "--marker-signer", &other],
            3,
            None,
        ),
    ] {
        let mut args = vec![strip];
        args.extend(&scope);
        let dry = run_as_given(&pool, &args).await;
        for line in [&format!("to_strip: {takes}\n"), &no_key] {
            assert!(dry.stdout.contains(line), "{line:?}: {}", dry.show());
        }
        match held {
            Some(n) => assert!(dry.stdout.contains(&unnamed(n)), "{}", dry.show()),
            None => assert!(!dry.stdout.contains(&unnamed("")), "{}", dry.show()),
        }
    }

    let manifest = |n: u8| dir.join(format!("named-{n}.jsonl"));
    let apply = |n: u8, count: &str, scope: &[&str]| -> Vec<String> {
        let path = manifest(n);
        let mut args = vec![strip, "--apply", "--expect-count", count];
        args.extend(["--manifest-out", s(&path), "--reason", "test"]);
        args.extend(["--signing-key-file", s(&key_file), "--signer", &server]);
        args.extend(["--batch-size", "1", "--max-batches", "1"]);
        args.extend(scope);
        args.iter().map(ToString::to_string).collect()
    };
    let run = |args: Vec<String>| {
        let pool = &pool;
        async move {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            run_as_given(pool, &args).await
        }
    };
    // None named.
    let done = run(confirm_as_given(&pool, apply(0, "0", &[])).await).await;
    assert!(done.stdout.contains("APPLIED: 0 row(s)"), "{}", done.show());
    // The same rows to strip, for another set of names.
    let named_only = ["--marker-signer", named.as_str()];
    let with = |flag| ["--marker-signer", named.as_str(), flag, forged.as_str()];
    let (as_marker, as_bare) = (with("--marker-signer"), with("--bare-signer"));
    // As many names, one of them another agent's, who signed no row.
    let mut as_other = as_marker;
    as_other[3] = &server;
    for (shown, taken) in [
        (&named_only[..], &as_marker[..]),
        (&as_marker[..], &named_only[..]),
        (&as_bare[..], &as_marker[..]),
        (&named_only[..], &as_bare[..]),
        (&as_marker[..], &as_other[..]),
    ] {
        let mut confirmed = confirm_as_given(&pool, apply(1, "2", shown)).await;
        let digest = confirmed.pop().expect("the digest");
        let mut args = apply(1, "2", taken);
        args.extend(["--confirm-strip".to_string(), digest]);
        let refused = run(args).await;
        assert_eq!(refused.code, 1, "{}", refused.show());
        assert!(
            refused.stderr.contains("--confirm-strip is not"),
            "{}",
            refused.show()
        );
        assert!(!manifest(1).exists());
    }
    assert_eq!(
        [row(1).await, row(2).await, row(3).await, row(4).await],
        before
    );

    // One small batch takes the named signer's first row, not the first row.
    let done = run(confirm_as_given(&pool, apply(2, "2", &as_marker)).await).await;
    assert_eq!(done.code, 0, "{}", done.show());
    assert!(done.stdout.contains("APPLIED: 1 row(s)"), "{}", done.show());
    let after = [row(1).await, row(2).await, row(3).await, row(4).await];
    assert_eq!(
        [&after[0], &after[1], &after[3]],
        [&before[0], &before[1], &before[3]]
    );
    assert_ne!(after[2], before[2]);
    // The audit row says who was named, and for which shape.
    let audited: Vec<serde_json::Value> = sqlx::query_scalar(
        "SELECT jsonb_build_array(details->'marker_signers', details->'bare_signers') \
           FROM security_events WHERE event_type = 'evidence.passage_strip'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let mut markers = [named.as_str(), forged.as_str()];
    markers.sort_unstable();
    assert_eq!(audited, [json!([markers, []])]);
    // The verification counts what is left for the same names.
    let path = manifest(2);
    let verify = ["verify-evidence-strip", "--manifest", s(&path)];
    let left = run_op(&pool, &verify).await;
    assert_eq!(left.code, 3, "{}", left.show());
    for line in ["to_strip: 1\n", &unnamed("1 (e.g. ")] {
        assert!(left.stdout.contains(line), "{line:?}: {}", left.show());
    }
}

/// The dry run lists the ids an apply with its batch options takes, and the
/// confirmation holds the apply to them: another limit, or a literature row that
/// moves a row into another batch, is refused.
#[sqlx::test(migrations = "../../migrations")]
async fn the_dry_run_lists_the_ids_a_limited_apply_takes(pool: PgPool) {
    let dir = scratch();
    let (server, _, key_file) = signer(&pool, &dir, 115).await;
    let (cli, cli_key, _) = signer(&pool, &dir, 116).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "strip-ids").await;
    let claim = fixture::seed_public_claim(&pool, agent, "strip: ids").await;
    paper(&pool, CLOSED, "Closed", Some("CC-BY-NC-4.0"), None).await;
    paper(&pool, OPEN, "Open", Some("CC-BY-4.0"), None).await;
    let seed = |n: u128, doi: &'static str| {
        let (pool, by) = (&pool, (cli, &cli_key));
        async move {
            guard(pool, "DISABLE").await;
            let id = old_row(pool, claim, by, doi, "level_1", &marker("T", doi)).await;
            sqlx::query("UPDATE evidence SET id = $2 WHERE id = $1")
                .bind(id)
                .bind(Uuid::from_u128(n))
                .execute(pool)
                .await
                .expect("an id in order");
            guard(pool, "ENABLE").await;
        }
    };
    // Two to a batch: one of the first two goes, none of the next two, both of
    // the two after, and the last.
    for (n, doi) in [
        (10, OPEN),
        (20, CLOSED),
        (30, OPEN),
        (40, OPEN),
        (50, CLOSED),
        (60, CLOSED),
        (70, CLOSED),
    ] {
        seed(n, doi).await;
    }
    let listed = |dry: &Run| -> Vec<(u8, u128)> {
        let lines = dry
            .stdout
            .lines()
            .filter_map(|l| l.strip_prefix("  batch "));
        lines
            .map(|l| {
                let (n, id) = l.split_once(": ").expect("an id");
                (n.parse().unwrap(), id.parse::<Uuid>().unwrap().as_u128())
            })
            .collect()
    };
    let strip = "strip-evidence-passages";
    for (limit, want) in [
        (
            vec!["--batch-size", "2"],
            vec![(1, 20), (2, 50), (2, 60), (3, 70)],
        ),
        (
            vec!["--batch-size", "2", "--max-batches", "2"],
            vec![(1, 20), (2, 50), (2, 60)],
        ),
        (
            vec!["--batch-size", "1", "--max-batches", "1"],
            vec![(1, 20)],
        ),
        (vec!["--max-batches", "0"], vec![]),
        (vec![], vec![(1, 20), (1, 50), (1, 60), (1, 70)]),
    ] {
        let mut args = vec![strip];
        args.extend(&limit);
        let dry = run_op(&pool, &args).await;
        assert_eq!(listed(&dry), want, "{limit:?}: {}", dry.show());
        let count = format!("takes {} of these row(s)", want.len());
        assert!(dry.stdout.contains(&count), "{}", dry.show());
    }

    let (manifest, server) = (dir.join("ids.jsonl"), server.to_string());
    let apply = |max: &'static str| {
        let mut args = vec![strip, "--apply", "--expect-count", "4"];
        args.extend(["--manifest-out", s(&manifest), "--reason", "test"]);
        args.extend(["--signing-key-file", s(&key_file), "--signer", &server]);
        args.extend(["--batch-size", "2", "--max-batches", max]);
        args.iter().map(ToString::to_string).collect::<Vec<_>>()
    };
    let refused = |args: Vec<String>| {
        let (pool, manifest) = (&pool, &manifest);
        async move {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let run = run_op(pool, &args).await;
            assert_eq!(run.code, 1, "{}", run.show());
            assert!(run.stdout.contains("to_strip: 4\n"), "{}", run.show());
            let why = "--confirm-strip is not";
            assert!(run.stderr.contains(why), "{}", run.show());
            assert!(!manifest.exists());
        }
    };
    let args = apply("2");
    let shown = confirm(&pool, &args.iter().map(String::as_str).collect::<Vec<_>>()).await;
    // A wider limit than the one shown.
    let mut wider = shown.clone();
    let at = wider.iter().position(|a| a == "--max-batches").unwrap();
    wider[at + 1] = "3".to_string();
    refused(wider).await;
    // One licensed row before them all: 50 now shares a batch with 40.
    seed(5, OPEN).await;
    refused(shown).await;

    let done = apply_op(&pool, &args.iter().map(String::as_str).collect::<Vec<_>>()).await;
    assert_eq!(done.code, 0, "{}", done.show());
    let taken: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM evidence WHERE raw_content LIKE '%Passage not retained%' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    // 5 and 10; then 20 and 30; 40 and 50.
    assert_eq!(taken, [20, 50].map(Uuid::from_u128), "{}", done.show());
}

/// The census reads the rows in pages of its own; the batches it lists are
/// counted across them. The last row of its first page ends one batch and the
/// row after it starts the next.
#[sqlx::test(migrations = "../../migrations")]
async fn the_listed_batches_count_on_past_the_censuss_own_page(pool: PgPool) {
    use epigraph_cli::operator::evidence_strip::MAX_BATCH;
    let dir = scratch();
    let (cli, cli_key, _) = signer(&pool, &dir, 119).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "strip-pages").await;
    let claim = fixture::seed_public_claim(&pool, agent, "strip: pages").await;
    paper(&pool, CLOSED, "Closed", Some("CC-BY-NC-4.0"), None).await;
    paper(&pool, OPEN, "Open", Some("CC-BY-4.0"), None).await;
    guard(&pool, "DISABLE").await;
    let by = (cli, &cli_key);
    let page = MAX_BATCH as u128;
    for (n, doi) in [(1, OPEN), (page, CLOSED), (page + 1, CLOSED)] {
        let id = old_row(&pool, claim, by, doi, "level_1", &marker("T", doi)).await;
        sqlx::query("UPDATE evidence SET id = $2 WHERE id = $1")
            .bind(id)
            .bind(Uuid::from_u128(n))
            .execute(&pool)
            .await
            .expect("an id in order");
    }
    sqlx::query(
        "INSERT INTO evidence (id, claim_id, evidence_type, content_hash, raw_content, \
                               signature, signer_id, properties) \
         SELECT lpad(to_hex(n), 32, '0')::uuid, e.claim_id, e.evidence_type, e.content_hash, \
                e.raw_content, e.signature, e.signer_id, e.properties \
           FROM evidence e, generate_series(2, $2) n WHERE e.id = $1",
    )
    .bind(Uuid::from_u128(1))
    .bind(i32::try_from(MAX_BATCH).unwrap() - 1)
    .execute(&pool)
    .await
    .expect("the rest of the page");
    guard(&pool, "ENABLE").await;
    let size = MAX_BATCH.to_string();
    let dry = run_op(&pool, &["strip-evidence-passages", "--batch-size", &size]).await;
    let [last, next] = [page, page + 1].map(Uuid::from_u128);
    let listed = format!("  batch 1: {last}\n  batch 2: {next}\n");
    assert!(dry.stdout.contains(&listed), "{}", dry.show());
}

/// A limited apply over the marker rows `rows` (id, DOI), two batches of
/// `size`, that waits at row 1 while `gone` is deleted. It is confirmed for
/// `count` rows to strip. The run, and the ids it stripped.
async fn applied_while_one_goes(
    pool: &PgPool,
    seed: u8,
    rows: &[(u128, &str)],
    (size, count): (&str, &str),
    gone: u128,
) -> (Run, Vec<u128>) {
    let dir = scratch();
    let (server, _, key_file) = signer(pool, &dir, seed).await;
    let (cli, cli_key, _) = signer(pool, &dir, seed + 1).await;
    let (agent, _) = fixture::seed_agent_with_group(pool, "strip-gone").await;
    let claim = fixture::seed_public_claim(pool, agent, "strip: gone").await;
    paper(pool, CLOSED, "Closed", Some("CC-BY-NC-4.0"), None).await;
    paper(pool, OPEN, "Open", Some("CC-BY-4.0"), None).await;
    guard(pool, "DISABLE").await;
    for (n, doi) in rows {
        let body = marker("T", doi);
        let id = old_row(pool, claim, (cli, &cli_key), doi, "level_1", &body).await;
        sqlx::query("UPDATE evidence SET id = $2 WHERE id = $1")
            .bind(id)
            .bind(Uuid::from_u128(*n))
            .execute(pool)
            .await
            .expect("an id in order");
    }
    guard(pool, "ENABLE").await;
    let (manifest, server, cli) = (dir.join("gone.jsonl"), server.to_string(), cli.to_string());
    let mut args = vec!["strip-evidence-passages", "--apply", "--expect-count"];
    args.extend([count, "--manifest-out", s(&manifest), "--reason", "test"]);
    args.extend(["--signing-key-file", s(&key_file), "--signer", &server]);
    args.extend(["--marker-signer", &cli, "--lock-timeout", "60s"]);
    args.extend(["--batch-size", size, "--max-batches", "2"]);
    let args = confirm_as_given(pool, args.iter().map(ToString::to_string).collect()).await;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut holder = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM evidence WHERE id = $1 FOR UPDATE")
        .bind(Uuid::from_u128(1))
        .execute(&mut *holder)
        .await
        .unwrap();
    let done = run_op_blocked_by(pool, &args, holder, async {
        let deleted = sqlx::query("DELETE FROM evidence WHERE id = $1")
            .bind(Uuid::from_u128(gone))
            .execute(pool)
            .await
            .expect("a row goes");
        assert_eq!(deleted.rows_affected(), 1);
    })
    .await;
    let taken: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM evidence WHERE raw_content LIKE '%Passage not retained%' ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    (done, taken.iter().map(Uuid::as_u128).collect())
}

/// A row before it goes while a limited run waits, so a row of a later batch
/// is read with this run's last: it is not one of the ids shown, and it stays.
#[sqlx::test(migrations = "../../migrations")]
async fn a_row_that_moves_into_a_limited_runs_last_page_is_left(pool: PgPool) {
    // Two to a batch: (1, 2) and (3, 4), then (5, 6).
    let rows = [
        (1, CLOSED),
        (2, OPEN),
        (3, OPEN),
        (4, CLOSED),
        (5, CLOSED),
        (6, CLOSED),
    ];
    let (done, taken) = applied_while_one_goes(&pool, 120, &rows, ("2", "4"), 3).await;
    assert_eq!(done.code, 0, "{}", done.show());
    assert_eq!(taken, [1, 4], "{}", done.show());
    let moved = "\n1 row(s) unchanged since the confirmed census moved into this run's pages";
    assert!(done.stdout.contains(moved), "{}", done.show());
    let changed = "became strippable or changed";
    assert!(!done.stdout.contains(changed), "{}", done.show());
}

/// A limited run reads no further than the last id shown, also when it has
/// committed fewer batches than its limit.
#[sqlx::test(migrations = "../../migrations")]
async fn a_limited_run_ends_at_the_last_id_it_showed(pool: PgPool) {
    let rows = [1, 2, 3, 4, 5].map(|n| (n, CLOSED));
    let (done, taken) = applied_while_one_goes(&pool, 122, &rows, ("1", "5"), 2).await;
    assert_eq!(done.code, 0, "{}", done.show());
    assert_eq!(taken, [1], "{}", done.show());
    // Row 3, read in the place of row 2. Not 4 or 5.
    let moved = "\n1 row(s) unchanged since the confirmed census moved into this run's pages";
    assert!(done.stdout.contains(moved), "{}", done.show());
}

/// The one row of `agent_keys` of `agent`.
async fn only_key(pool: &PgPool, agent: Uuid, key: &AgentSigner, row: &str) {
    sqlx::query("DELETE FROM agent_keys WHERE agent_id = $1")
        .bind(agent)
        .execute(pool)
        .await
        .expect("no other key");
    sqlx::query(&format!(
        "INSERT INTO agent_keys (agent_id, public_key, key_type, status, valid_from, valid_until, \
                                 revocation_reason) \
         VALUES ($1, $2, {row})"
    ))
    .bind(agent)
    .bind(key.public_key().to_vec())
    .execute(pool)
    .await
    .expect("key row");
}

/// Which keys of the signer prove a row, on either shape: those the claim and
/// edge verifiers admit for the row's date.
#[sqlx::test(migrations = "../../migrations")]
async fn a_row_is_proven_only_by_a_key_admitted_for_its_date(pool: PgPool) {
    let dir = scratch();
    let (cli, _, _) = signer(&pool, &dir, 83).await;
    let old = AgentSigner::from_bytes(&[84; 32]).unwrap();
    let (agent, _) = fixture::seed_agent_with_group(&pool, "strip-keys").await;
    let claim = fixture::seed_public_claim(&pool, agent, "strip: keys").await;
    paper(&pool, CLOSED, "Closed", Some("CC-BY-NC-4.0"), None).await;
    guard(&pool, "DISABLE").await;
    let body = marker("T", CLOSED);
    old_row(&pool, claim, (cli, &old), CLOSED, "Page 1", PASSAGE).await;
    old_row(&pool, claim, (cli, &old), CLOSED, "level_1", &body).await;
    guard(&pool, "ENABLE").await;
    let named = cli.to_string();
    let (open, shut) = ("now() - interval '9 days'", "now() - interval '5 days'");
    let (held, none) = (
        "is revoked, pending, or outside its window at the row's date: 2 (e.g. ",
        "signed under no key of that agent: 2 (e.g. ",
    );
    for (row, label) in [
        (format!("'signing', 'active', {open}, NULL, NULL"), None),
        (
            format!("'signing', 'rotated', {open}, now() + interval '1 day', NULL"),
            None,
        ),
        (
            format!("'identity-legacy', 'active', {open}, NULL, NULL"),
            None,
        ),
        (
            format!("'signing', 'rotated', {open}, {shut}, NULL"),
            Some(held),
        ),
        (
            format!("'signing', 'expired', {open}, {shut}, NULL"),
            Some(held),
        ),
        (
            "'signing', 'active', now() + interval '1 year', NULL, NULL".to_string(),
            Some(held),
        ),
        (
            format!("'signing', 'revoked', {open}, NULL, 'compromised'"),
            Some(held),
        ),
        (
            format!("'identity-legacy', 'revoked', {open}, NULL, 'compromised'"),
            Some(held),
        ),
        (
            format!("'signing', 'pending', {open}, NULL, NULL"),
            Some(held),
        ),
        (
            format!("'encryption', 'active', {open}, NULL, NULL"),
            Some(none),
        ),
    ] {
        only_key(&pool, cli, &old, &row).await;
        let dry = run_op(&pool, &["strip-evidence-passages", "--bare-signer", &named]).await;
        let strip = format!("to_strip: {}\n", if label.is_none() { 2 } else { 0 });
        assert!(dry.stdout.contains(&strip), "{row}: {}", dry.show());
        if let Some(label) = label {
            assert!(dry.stdout.contains(label), "{row}: {}", dry.show());
        }
    }
}

/// An irreversible strip rests on a licence somebody recorded, on none being
/// recorded, or on no paper row at all. The dry run says how many rows, papers
/// and keys each is, and a key that is not a DOI is held while no licence is
/// recorded for it: it may be somebody's own document.
#[sqlx::test(migrations = "../../migrations")]
async fn the_dry_run_says_what_each_strip_rests_on(pool: PgPool) {
    const UNRECORDED: &str = "10.5555/unrecorded.1";
    const URL: &str = "https://example.org/notebook";
    const URN: &str = "urn:epigraph:doc:note-0011223344556677";
    const CLOSED_URN: &str = "urn:epigraph:doc:book-0011223344556677";
    let dir = scratch();
    let (cli, cli_key, _) = signer(&pool, &dir, 58).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "strip-basis").await;
    let claim = fixture::seed_public_claim(&pool, agent, "strip: basis").await;
    let empty = run_op(&pool, &["strip-evidence-passages"]).await;
    for line in [
        "that does not permit retention: 0 row(s), 0 paper(s), 0 key(s)\n",
        "recorded: a DOI with no paper row: 0 row(s), 0 paper(s), 0 key(s)\n",
        "neither a DOI nor a placeholder: 0 key(s), 0 row(s)\n",
    ] {
        assert!(empty.stdout.contains(line), "{line:?}: {}", empty.show());
    }

    let work = "urn:epigraph:doc:split-w-0011223344556677";
    paper(&pool, CLOSED, "Closed", Some("CC-BY-NC-4.0"), None).await;
    paper(&pool, OPEN, "Open", Some("CC-BY-4.0"), None).await;
    paper(&pool, UNRECORDED, "Unrecorded", None, None).await;
    paper(&pool, URL, "Notebook", None, None).await;
    paper(&pool, URN, "Note", None, None).await;
    paper(&pool, CLOSED_URN, "Book", Some("CC-BY-NC-4.0"), None).await;
    // The merged row has no licence, and is not what answers.
    paper(&pool, "unknown", "Merged", None, None).await;
    paper(&pool, work, "Work", Some("CC-BY-NC-4.0"), None).await;
    let split = fixture::seed_public_claim(&pool, agent, "strip: basis, split").await;
    asserts(&pool, split, work).await;
    guard(&pool, "DISABLE").await;
    let mut ids = std::collections::HashMap::new();
    for (claim, doi, rows) in [
        (claim, CLOSED, 2),
        (claim, OPEN, 1),
        (claim, UNRECORDED, 1),
        (claim, GONE, 1),
        (claim, URL, 3),
        // No paper row has this one.
        (claim, "https://example.org/gone", 1),
        (claim, URN, 1),
        (claim, "lab-book-7", 1),
        (claim, CLOSED_URN, 1),
        (split, "unknown", 1),
    ] {
        for n in 0..rows {
            let target = format!("level_{n}");
            let body = marker("T", doi);
            let id = old_row(&pool, claim, (cli, &cli_key), doi, &target, &body).await;
            ids.insert(doi, id);
        }
    }
    guard(&pool, "ENABLE").await;

    let dry = run_op(&pool, &["strip-evidence-passages"]).await;
    let one = |label: &str, papers: u32, key: &str| {
        format!(
            "    {label}: 1 row(s), {papers} paper(s), 1 key(s)\n      keys, e.g. {key:?} (1)\n\
             \x20     rows, e.g. {}\n",
            ids[key]
        )
    };
    for text in [
        "to_strip: 6\n".to_string(),
        format!(
            "    a recorded licence that does not permit retention: 4 row(s), 3 paper(s), 3 \
             key(s)\n      keys, e.g. {CLOSED:?} (2), \"unknown\" (1), {CLOSED_URN:?} (1)\n"
        ),
        one("NO licence recorded: a DOI with a paper row", 1, UNRECORDED),
        one("NO licence recorded: a DOI with no paper row", 0, GONE),
        one("NO licence recorded: a urn: key", 1, URN),
        one("NO licence recorded: another kind of key", 0, "lab-book-7"),
        format!(
            "    NO licence recorded: a URL key: 4 row(s), 1 paper(s), 2 key(s)\n      keys, \
             e.g. {URL:?} (3), \"https://example.org/gone\" (1)\n"
        ),
        format!("neither a DOI nor a placeholder: 5 key(s), 7 row(s)\n  {URL:?}: 3\n"),
        "STILL HOLDING text no licence is shown to permit: 6\n".to_string(),
    ] {
        assert!(dry.stdout.contains(&text), "{text:?}: {}", dry.show());
    }
}

/// A current `asserts` edge from the paper keyed `doi` to `claim`.
async fn asserts(db: impl sqlx::PgExecutor<'_>, claim: Uuid, doi: &str) {
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         SELECT id, 'paper', $1, 'claim', 'asserts' FROM papers WHERE doi = $2",
    )
    .bind(claim)
    .bind(doi)
    .execute(db)
    .await
    .expect("asserts");
}

/// The DOI's own paper records nothing, and a licensed work asserts the claim:
/// the passage may be that work's. A licence recorded as closed under the DOI
/// answers for its own text.
#[sqlx::test(migrations = "../../migrations")]
async fn a_licensed_work_asserting_the_claim_holds_a_row_nobody_licensed(pool: PgPool) {
    let dir = scratch();
    let (cli, cli_key, _) = signer(&pool, &dir, 65).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "strip-asserter").await;
    let claim = fixture::seed_public_claim(&pool, agent, "strip: asserter").await;
    paper(&pool, CLOSED, "Closed", None, None).await;
    paper(&pool, OPEN, "Work", Some("CC-BY-4.0"), None).await;
    asserts(&pool, claim, OPEN).await;
    guard(&pool, "DISABLE").await;
    let body = marker("W", CLOSED);
    let id = old_row(&pool, claim, (cli, &cli_key), CLOSED, "level_3", &body).await;
    guard(&pool, "ENABLE").await;
    let dry = run_op(&pool, &["strip-evidence-passages"]).await;
    let held = format!("a paper asserting its claim may permit retention: 1 (e.g. {id})\n");
    assert!(dry.stdout.contains("to_strip: 0\n"), "{}", dry.show());
    assert!(dry.stdout.contains(&held), "{}", dry.show());
    licence(&pool, CLOSED, "CC-BY-NC-4.0").await;
    let dry = run_op(&pool, &["strip-evidence-passages"]).await;
    assert!(dry.stdout.contains("to_strip: 1\n"), "{}", dry.show());
}

/// The dry run's line of the licence text `text`.
fn read_as(text: &str, rows: u32, reading: &str) -> String {
    format!("  {text:?}: {rows} row(s), {reading}")
}

/// A licence text is free text, and a strip rests only on one known to refuse:
/// an open licence in another spelling holds its row, on the DOI's own paper
/// and on a paper asserting the claim, and the dry run prints every text.
#[sqlx::test(migrations = "../../migrations")]
async fn a_licence_text_nobody_can_read_holds_the_row(pool: PgPool) {
    let dir = scratch();
    let (cli, cli_key, _) = signer(&pool, &dir, 80).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "strip-texts").await;
    let texts = [
        "CC BY 4.0 International",
        "https://creativecommons.org/licenses/by/4.0/",
        "MIT",
        "a letter from the publisher",
    ];
    guard(&pool, "DISABLE").await;
    let mut held = Vec::new();
    for (n, text) in texts.iter().enumerate() {
        let claim = fixture::seed_public_claim(&pool, agent, &format!("strip: text {n}")).await;
        let doi = format!("10.5555/text.{n}");
        paper(&pool, &doi, "T", Some(text), None).await;
        let body = marker("W", &doi);
        held.push(old_row(&pool, claim, (cli, &cli_key), &doi, "level_3", &body).await);
    }
    // No licence under the DOI, and a work asserting the claim has such a text;
    // so has the only work asserting a placeholder's claim.
    paper(
        &pool,
        OPEN,
        "Work",
        Some("open access, see the letter"),
        None,
    )
    .await;
    for doi in [GONE, "unknown"] {
        let claim = fixture::seed_public_claim(&pool, agent, &format!("strip: {doi}")).await;
        asserts(&pool, claim, OPEN).await;
        let body = marker("W", doi);
        held.push(old_row(&pool, claim, (cli, &cli_key), doi, "level_3", &body).await);
    }
    let claim = fixture::seed_public_claim(&pool, agent, "strip: known").await;
    paper(
        &pool,
        CLOSED,
        "Closed",
        Some("CC BY-NC 4.0 International"),
        None,
    )
    .await;
    let body = marker("W", CLOSED);
    for target in ["level_1", "level_2"] {
        old_row(&pool, claim, (cli, &cli_key), CLOSED, target, &body).await;
    }
    guard(&pool, "ENABLE").await;

    let dry = run_op(&pool, &["strip-evidence-passages"]).await;
    let holds = "NOT RECOGNISED, holds its rows until normalised\n";
    let mut lines: Vec<String> = texts.iter().map(|t| read_as(t, 1, holds)).collect();
    lines.extend([
        "to_strip: 2\n".to_string(),
        format!("permit: {}\n", held.len()),
        "it may permit retention until normalised: 5 (e.g. ".to_string(),
        "a paper asserting its claim may permit retention: 1 (e.g. ".to_string(),
        read_as("open access, see the letter", 2, holds),
        read_as(
            "CC BY-NC 4.0 International",
            2,
            "does not permit retention\n",
        ),
    ]);
    for line in &lines {
        assert!(dry.stdout.contains(line), "{line:?}: {}", dry.show());
    }
}

/// A word for "nobody recorded one" is not a recorded licence: a licensed work
/// asserting the claim still holds the row, and a key that is not a DOI is
/// still held.
#[sqlx::test(migrations = "../../migrations")]
async fn a_placeholder_licence_records_nothing(pool: PgPool) {
    let dir = scratch();
    let (cli, cli_key, _) = signer(&pool, &dir, 81).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "strip-no-licence").await;
    let claim = fixture::seed_public_claim(&pool, agent, "strip: no licence").await;
    let asserted = fixture::seed_public_claim(&pool, agent, "strip: asserted").await;
    paper(&pool, OPEN, "Work", Some("CC-BY-4.0"), None).await;
    asserts(&pool, asserted, OPEN).await;
    guard(&pool, "DISABLE").await;
    let words = ["unknown", "n/a", "TBD", "none", "not recorded"];
    for (n, word) in words.iter().enumerate() {
        for (claim, doi) in [
            (asserted, format!("10.5555/word.{n}")),
            (claim, format!("urn:epigraph:doc:note-{n}")),
            (claim, format!("https://example.org/note-{n}")),
        ] {
            paper(&pool, &doi, "T", Some(word), None).await;
            let body = marker("W", &doi);
            old_row(&pool, claim, (cli, &cli_key), &doi, "level_3", &body).await;
        }
    }
    paper(&pool, CLOSED, "T", Some("unknown"), None).await;
    let body = marker("W", CLOSED);
    old_row(&pool, claim, (cli, &cli_key), CLOSED, "level_3", &body).await;
    guard(&pool, "ENABLE").await;
    let dry = run_op(&pool, &["strip-evidence-passages"]).await;
    for line in [
        "to_strip: 1\n".to_string(),
        "NO licence recorded: a DOI with a paper row: 1 row(s)".to_string(),
        "NO licence recorded: a urn: key: 5 row(s)".to_string(),
        "NO licence recorded: a URL key: 5 row(s)".to_string(),
        "a paper asserting its claim may permit retention: 5 (e.g. ".to_string(),
        read_as("unknown", 4, "read as no licence recorded\n"),
        read_as("TBD", 3, "read as no licence recorded\n"),
    ] {
        assert!(dry.stdout.contains(&line), "{line:?}: {}", dry.show());
    }
}

/// A DOI is case-insensitive and its stored key is not folded: a licensed row
/// of the same document under another letter case keeps the passage, with a
/// paper row under the evidence's own spelling and, after a merge has taken
/// that row away, without one. So does one of a work asserting the claim.
#[sqlx::test(migrations = "../../migrations")]
async fn a_licensed_row_under_another_letter_case_holds_the_row(pool: PgPool) {
    const UPPER: &str = "10.5555/CaSe.1";
    const LOWER: &str = "10.5555/case.1";
    let dir = scratch();
    let (cli, cli_key, _) = signer(&pool, &dir, 82).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "strip-case").await;
    let asserted = fixture::seed_public_claim(&pool, agent, "strip: case, asserted").await;
    let bare = fixture::seed_public_claim(&pool, agent, "strip: case, not asserted").await;
    let works = fixture::seed_public_claim(&pool, agent, "strip: case, a work's").await;
    paper(&pool, UPPER, "Duplicate", Some("CC-BY-NC-4.0"), None).await;
    paper(&pool, LOWER, "Canonical", Some("CC-BY-4.0"), None).await;
    asserts(&pool, asserted, UPPER).await;
    asserts(&pool, works, UPPER).await;
    guard(&pool, "DISABLE").await;
    let mut held = Vec::new();
    for (claim, doi) in [(asserted, UPPER), (bare, UPPER), (works, "unknown")] {
        let body = marker("W", doi);
        held.push(old_row(&pool, claim, (cli, &cli_key), doi, "level_3", &body).await);
    }
    guard(&pool, "ENABLE").await;
    let label = "under another spelling of its key may permit retention: ";
    let dry = run_op(&pool, &["strip-evidence-passages"]).await;
    assert!(dry.stdout.contains("to_strip: 0\n"), "{}", dry.show());
    let three = format!("{label}3 (e.g. ");
    assert!(dry.stdout.contains(&three), "{}", dry.show());

    let id = |doi: &'static str| {
        let pool = &pool;
        async move {
            sqlx::query_scalar::<_, Uuid>("SELECT id FROM papers WHERE doi = $1")
                .bind(doi)
                .fetch_one(pool)
                .await
                .unwrap()
                .to_string()
        }
    };
    let (duplicate, canonical) = (id(UPPER).await, id(LOWER).await);
    // A merge refuses a duplicate that has a licence of its own.
    sqlx::query("UPDATE papers SET licence = NULL WHERE doi = $1")
        .bind(UPPER)
        .execute(&pool)
        .await
        .expect("no licence");
    let merged = dir.join("merge.jsonl");
    let mut merge = vec!["merge-papers", "--duplicate", &duplicate];
    merge.extend(["--canonical", &canonical, "--apply", "--confirm-count", "2"]);
    merge.extend([
        "--manifest-out",
        s(&merged),
        "--reason",
        "same_document_key",
    ]);
    let merge = run_op(&pool, &merge).await;
    assert_eq!(merge.code, 0, "{}", merge.show());
    let dry = run_op(&pool, &["strip-evidence-passages"]).await;
    assert!(dry.stdout.contains("to_strip: 0\n"), "{}", dry.show());
    // The other two are now asserted by the licensed paper itself.
    let one = format!("{label}1 (e.g. {})", held[1]);
    assert!(dry.stdout.contains(&one), "{}", dry.show());

    // A twin that refuses changes nothing.
    licence(&pool, LOWER, "CC-BY-NC-4.0").await;
    let dry = run_op(&pool, &["strip-evidence-passages"]).await;
    assert!(dry.stdout.contains("to_strip: 3\n"), "{}", dry.show());
}

/// Another client's note under the named signer's id: the id is a claim, the
/// signature is the proof, and this one is another key's.
#[sqlx::test(migrations = "../../migrations")]
async fn a_bare_body_the_named_signer_did_not_sign_is_held(pool: PgPool) {
    let dir = scratch();
    let (cli, cli_key, _) = signer(&pool, &dir, 68).await;
    let (_, client_key, _) = signer(&pool, &dir, 69).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "strip-unproven").await;
    let claim = fixture::seed_public_claim(&pool, agent, "strip: unproven").await;
    paper(&pool, CLOSED, "Closed", Some("CC-BY-NC-4.0"), None).await;
    guard(&pool, "DISABLE").await;
    let ours = old_row(&pool, claim, (cli, &cli_key), CLOSED, "Page 1", PASSAGE).await;
    let forged = old_row(&pool, claim, (cli, &client_key), CLOSED, "Page 1", PASSAGE).await;
    guard(&pool, "ENABLE").await;
    let cli = cli.to_string();
    let dry = run_op(&pool, &["strip-evidence-passages", "--bare-signer", &cli]).await;
    for text in [
        "to_strip: 1\n".to_string(),
        format!("signed under no key of that agent: 1 (e.g. {forged})\n"),
        format!("{cli} [named]: 2 "),
    ] {
        assert!(dry.stdout.contains(&text), "{text:?}: {}", dry.show());
    }
    let basis = format!("      rows, e.g. {ours}\n");
    assert!(dry.stdout.contains(&basis), "{}", dry.show());
}

/// Anyone can compute a seed-derived key's private half, so a signature under
/// one proves no signer: on the agent, or on a row of `agent_keys` of any type.
#[sqlx::test(migrations = "../../migrations")]
async fn a_body_signed_under_a_seed_derived_key_is_held(pool: PgPool) {
    let dir = scratch();
    let (cli, cli_key, _) = signer(&pool, &dir, 70).await;
    let (other, _, _) = signer(&pool, &dir, 72).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "strip-seed-derived").await;
    let claim = fixture::seed_public_claim(&pool, agent, "strip: seed-derived").await;
    paper(&pool, CLOSED, "Closed", Some("CC-BY-NC-4.0"), None).await;
    guard(&pool, "DISABLE").await;
    let id = old_row(&pool, claim, (cli, &cli_key), CLOSED, "Page 1", PASSAGE).await;
    guard(&pool, "ENABLE").await;
    let named = cli.to_string();
    let args = ["strip-evidence-passages", "--bare-signer", &named];
    let dry = run_op(&pool, &args).await;
    assert!(dry.stdout.contains("to_strip: 1\n"), "{}", dry.show());

    sqlx::query("UPDATE agents SET key_kind = 'seed-derived' WHERE id = $1")
        .bind(cli)
        .execute(&pool)
        .await
        .expect("seed-derived");
    let held = |id| format!("signed under a key anyone can compute: 1 (e.g. {id})\n");
    let dry = run_op(&pool, &args).await;
    for line in ["to_strip: 0\n", &held(id)] {
        assert!(dry.stdout.contains(line), "{line:?}: {}", dry.show());
    }
    for key_type in ["identity-legacy", "signing"] {
        let row = format!("'{key_type}', 'active', now() - interval '1 day', NULL, NULL");
        only_key(&pool, cli, &cli_key, &row).await;
        let dry = run_op(&pool, &args).await;
        for line in ["to_strip: 0\n", &held(id)] {
            assert!(dry.stdout.contains(line), "{key_type}: {}", dry.show());
        }
    }

    // Nor when another agent enrolled it, with no row left that names its own.
    sqlx::query("DELETE FROM evidence WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .expect("the first row");
    guard(&pool, "DISABLE").await;
    let id = old_row(&pool, claim, (other, &cli_key), CLOSED, "Page 2", PASSAGE).await;
    guard(&pool, "ENABLE").await;
    let row = "'signing', 'active', now() - interval '1 day', NULL, NULL";
    only_key(&pool, other, &cli_key, row).await;
    let named = other.to_string();
    let args = ["strip-evidence-passages", "--bare-signer", &named];
    let dry = run_op(&pool, &args).await;
    for line in ["to_strip: 0\n", &held(id)] {
        assert!(dry.stdout.contains(line), "{line:?}: {}", dry.show());
    }
}

/// A key proves its signer only when nobody but its holder can have it. One
/// that a recorded name, ORCID or model and prompt gives, or that was a
/// built-in default, holds its row under a reason of its own, on an agent
/// whose `key_kind` says nothing of it and on another that enrolled it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_signer_is_proven_only_by_a_key_of_its_own(pool: PgPool) {
    use epigraph_crypto::did_key::{keypair_from_name, keypair_from_orcid};
    use epigraph_crypto::keypair_from_llm_agent_prehashed;
    let dir = scratch();
    let (agent, _) = fixture::seed_agent_with_group(&pool, "strip-own-key").await;
    let claim = fixture::seed_public_claim(&pool, agent, "strip: own key").await;
    paper(&pool, CLOSED, "Closed", Some("CC-BY-NC-4.0"), None).await;
    let prompt = blake3::hash(b"prompt").to_hex().to_string();
    let orcid = "0000-0002-1825-0097";
    let own = AgentSigner::from_bytes(&[94; 32]).unwrap();
    let model = keypair_from_llm_agent_prehashed("m", &prompt);
    let earlier = blake3::hash(b"earlier prompt").to_hex().to_string();
    let other_hash = blake3::hash(b"another prompt").to_hex().to_string();
    let by_url = "0000-0002-1694-233X";
    let url = format!("https://orcid.org/{by_url}");
    let by_http = "0000-0001-2345-6789";
    let http = format!("http://orcid.org/{by_http}");
    let (in_properties, upper) = (Some(prompt.clone()), Some(other_hash.to_uppercase()));
    // (key, name, ORCID, prompt hash recorded), whether it proves
    let cases = [
        (
            keypair_from_name("Wren Halloway"),
            "Wren Halloway",
            None,
            None,
            false,
        ),
        (
            keypair_from_name("org:Halloway Lab"),
            "Halloway Lab",
            None,
            None,
            false,
        ),
        (keypair_from_orcid(orcid), "W. H.", Some(orcid), None, false),
        (
            keypair_from_orcid(&url),
            "W. H. Url",
            Some(by_url),
            None,
            false,
        ),
        (
            keypair_from_orcid(&http),
            "W. H. Http",
            Some(by_http),
            None,
            false,
        ),
        (
            keypair_from_name("document-ingest-cli"),
            "Loader",
            None,
            None,
            false,
        ),
        (
            keypair_from_name("workflow-ingest-system"),
            "Flows",
            None,
            None,
            false,
        ),
        (model, "model", None, in_properties.clone(), false),
        (
            keypair_from_llm_agent_prehashed("m", &other_hash),
            "upper",
            None,
            upper,
            false,
        ),
        (
            keypair_from_llm_agent_prehashed("m", &earlier),
            "snapshot",
            None,
            in_properties.clone(),
            false,
        ),
        (
            own,
            "Wren H",
            Some("0000-0001-5109-3700"),
            in_properties,
            true,
        ),
    ];
    let mut signers = Vec::new();
    for (key, name, orcid, llm, _) in &cases {
        let properties = match llm {
            Some(hash) => json!({"llm_model": "m", "llm_prompt_hash": hash}),
            None => json!({}),
        };
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO agents (public_key, agent_type, key_kind, display_name, orcid, \
                                 properties) \
             VALUES ($1, 'system', 'ed25519', $2, $3, $4) RETURNING id",
        )
        .bind(key.public_key().to_vec())
        .bind(name)
        .bind(orcid)
        .bind(properties)
        .fetch_one(&pool)
        .await
        .expect("signer agent");
        if *name == "snapshot" {
            sqlx::query(
                "INSERT INTO agent_prompt_snapshots (agent_id, context_key, model, prompt_hash, \
                                                     in_prompt, parts_key) \
                 VALUES ($1, 'folder', 'm', $2, '{}', \
                         public.epigraph_prompt_parts_key('{}', '{}', '{}', '{}'))",
            )
            .bind(id)
            .bind(&earlier)
            .execute(&pool)
            .await
            .expect("prompt snapshot");
        }
        signers.push(id);
    }
    let body = marker("T", CLOSED);
    let label = "signed under a key derived from a recorded name, ORCID or model, or a former \
                 default: 1 (e.g. ";
    let (other, _, _) = signer(&pool, &dir, 95).await;
    for ((key, name, _, _, proves), id) in cases.iter().zip(signers) {
        for by in [id, other] {
            if by == other {
                let row = "'signing', 'active', now() - interval '1 day', NULL, NULL";
                only_key(&pool, other, key, row).await;
            }
            guard(&pool, "DISABLE").await;
            let row = old_row(&pool, claim, (by, key), CLOSED, "level_1", &body).await;
            guard(&pool, "ENABLE").await;
            let dry = run_op(&pool, &["strip-evidence-passages"]).await;
            let strips = format!("to_strip: {}\n", u8::from(*proves));
            assert!(dry.stdout.contains(&strips), "{name}: {}", dry.show());
            // Its signer's, or those of the agent whose key the signer enrolled.
            let read = format!("to strip and held: {}\n", u8::from(*name == "snapshot"));
            assert!(dry.stdout.contains(&read), "{name}: {}", dry.show());
            let held = dry.stdout.contains(&format!("{label}{row})"));
            assert_eq!(held, !proves, "{name}: {}", dry.show());
            sqlx::query("DELETE FROM evidence WHERE id = $1")
                .bind(row)
                .execute(&pool)
                .await
                .expect("the next case");
        }
    }
}

/// Nor does one its own recorded name gives, enrolled beside its real key: no
/// agent row carries that key, so only the signer's own record gives it away.
#[sqlx::test(migrations = "../../migrations")]
async fn a_name_key_enrolled_beside_the_agents_own_key_proves_nothing(pool: PgPool) {
    use epigraph_crypto::did_key::keypair_from_name;
    let dir = scratch();
    let (cli, cli_key, _) = signer(&pool, &dir, 118).await;
    sqlx::query("UPDATE agents SET display_name = 'Wren Halloway' WHERE id = $1")
        .bind(cli)
        .execute(&pool)
        .await
        .expect("a name");
    let by_name = keypair_from_name("Wren Halloway");
    let row = "'signing', 'active', now() - interval '1 day', NULL, NULL";
    only_key(&pool, cli, &by_name, row).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "strip-beside").await;
    let claim = fixture::seed_public_claim(&pool, agent, "strip: beside").await;
    paper(&pool, CLOSED, "Closed", Some("CC-BY-NC-4.0"), None).await;
    guard(&pool, "DISABLE").await;
    let body = marker("T", CLOSED);
    let held = old_row(&pool, claim, (cli, &by_name), CLOSED, "level_1", &body).await;
    let own = old_row(&pool, claim, (cli, &cli_key), CLOSED, "level_2", &body).await;
    guard(&pool, "ENABLE").await;
    let dry = run_op(&pool, &["strip-evidence-passages"]).await;
    for line in [
        "to_strip: 1\n".to_string(),
        format!("batch 1: {own}\n"),
        format!("or a former default: 1 (e.g. {held})"),
    ] {
        assert!(dry.stdout.contains(&line), "{line:?}: {}", dry.show());
    }
}

/// Nor does a small-order public key, under which a signature needs no private
/// key: the one here verifies over any message.
#[sqlx::test(migrations = "../../migrations")]
async fn a_body_signed_under_a_small_order_key_is_held(pool: PgPool) {
    let dir = scratch();
    let (cli, cli_key, _) = signer(&pool, &dir, 117).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "strip-small-order").await;
    let claim = fixture::seed_public_claim(&pool, agent, "strip: small order").await;
    paper(&pool, CLOSED, "Closed", Some("CC-BY-NC-4.0"), None).await;
    guard(&pool, "DISABLE").await;
    let body = marker("T", CLOSED);
    let id = old_row(&pool, claim, (cli, &cli_key), CLOSED, "level_1", &body).await;
    let dry = run_op(&pool, &["strip-evidence-passages"]).await;
    assert!(dry.stdout.contains("to_strip: 1\n"), "{}", dry.show());

    let (mut key, mut signature) = ([0u8; 32], [0u8; 64]);
    (key[0], signature[0]) = (1, 1);
    for message in [b"one", b"two"] {
        let digest = blake3::hash(message);
        let kind = SignedEntity::Evidence;
        let verified = SignatureVerifier::verify_entity(&key, kind, digest.as_bytes(), &signature);
        assert!(verified.unwrap().is_some());
    }
    sqlx::query("DELETE FROM agent_keys WHERE agent_id = $1")
        .bind(cli)
        .execute(&pool)
        .await
        .expect("no other key");
    sqlx::query("UPDATE agents SET public_key = $2 WHERE id = $1")
        .bind(cli)
        .bind(key.to_vec())
        .execute(&pool)
        .await
        .expect("the key");
    sqlx::query("UPDATE evidence SET signature = $2 WHERE id = $1")
        .bind(id)
        .bind(signature.to_vec())
        .execute(&pool)
        .await
        .expect("the signature");
    guard(&pool, "ENABLE").await;
    let dry = run_op(&pool, &["strip-evidence-passages"]).await;
    let held = format!("signed under a key anyone can compute: 1 (e.g. {id})");
    for line in ["to_strip: 0\n", &held] {
        assert!(dry.stdout.contains(line), "{line:?}: {}", dry.show());
    }
}

/// A placeholder DOI is settled only by a RECORDED licence of the work asserting
/// the claim. A word for "nobody recorded one" on that work is not one, so its
/// rows keep their passages; with a licence known to refuse they are stripped.
#[sqlx::test(migrations = "../../migrations")]
async fn a_placeholder_licence_settles_no_placeholder_doi(pool: PgPool) {
    let dir = scratch();
    let (cli, cli_key, _) = signer(&pool, &dir, 96).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "strip-unsettled").await;
    let words = ["unknown", "n/a", "TBD", "none", "not recorded"];
    guard(&pool, "DISABLE").await;
    for (n, word) in words.iter().enumerate() {
        let claim = fixture::seed_public_claim(&pool, agent, &format!("strip: word {n}")).await;
        let work = format!("10.5555/work.{n}");
        paper(&pool, &work, "Work", Some(word), None).await;
        asserts(&pool, claim, &work).await;
        let body = marker("W", "unknown");
        old_row(&pool, claim, (cli, &cli_key), "unknown", "level_3", &body).await;
    }
    guard(&pool, "ENABLE").await;
    let dry = run_op(&pool, &["strip-evidence-passages"]).await;
    for line in [
        "to_strip: 0\n",
        "the papers asserting its claim do not settle its licence: 5 (e.g. ",
    ] {
        assert!(dry.stdout.contains(line), "{line:?}: {}", dry.show());
    }
    licence(&pool, "10.5555/work.0", "CC-BY-NC-4.0").await;
    let dry = run_op(&pool, &["strip-evidence-passages"]).await;
    assert!(dry.stdout.contains("to_strip: 1\n"), "{}", dry.show());
}

/// A paper row under another letter case of the DOI holds the evidence row while
/// nobody can read its licence, as one that permits does.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unread_licence_under_another_letter_case_holds_the_row(pool: PgPool) {
    const UPPER: &str = "10.5555/TwIn.1";
    const LOWER: &str = "10.5555/twin.1";
    let dir = scratch();
    let (cli, cli_key, _) = signer(&pool, &dir, 97).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "strip-twin-text").await;
    let claim = fixture::seed_public_claim(&pool, agent, "strip: twin text").await;
    paper(&pool, UPPER, "Own", Some("CC-BY-NC-4.0"), None).await;
    paper(&pool, LOWER, "Twin", Some("CC BY 4.0 International"), None).await;
    guard(&pool, "DISABLE").await;
    let body = marker("W", UPPER);
    let id = old_row(&pool, claim, (cli, &cli_key), UPPER, "level_3", &body).await;
    guard(&pool, "ENABLE").await;
    let dry = run_op(&pool, &["strip-evidence-passages"]).await;
    let held = format!("under another spelling of its key may permit retention: 1 (e.g. {id})\n");
    for line in ["to_strip: 0\n", &held] {
        assert!(dry.stdout.contains(line), "{line:?}: {}", dry.show());
    }
    licence(&pool, LOWER, "CC-BY-NC-4.0").await;
    let dry = run_op(&pool, &["strip-evidence-passages"]).await;
    assert!(dry.stdout.contains("to_strip: 1\n"), "{}", dry.show());
}

/// A key is judged at the row's date, not today's: one rotated since proves a
/// row written while it was valid, and one valid today does not prove a row
/// from before it was.
#[sqlx::test(migrations = "../../migrations")]
async fn a_key_is_judged_at_the_date_of_the_row(pool: PgPool) {
    let dir = scratch();
    let (cli, _, _) = signer(&pool, &dir, 98).await;
    let old = AgentSigner::from_bytes(&[99; 32]).unwrap();
    let (agent, _) = fixture::seed_agent_with_group(&pool, "strip-dated").await;
    let claim = fixture::seed_public_claim(&pool, agent, "strip: dated").await;
    paper(&pool, CLOSED, "Closed", Some("CC-BY-NC-4.0"), None).await;
    guard(&pool, "DISABLE").await;
    let body = marker("T", CLOSED);
    let id = old_row(&pool, claim, (cli, &old), CLOSED, "level_1", &body).await;
    sqlx::query("UPDATE evidence SET created_at = now() - interval '7 days' WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .expect("an old row");
    guard(&pool, "ENABLE").await;
    let (nine, five) = ("now() - interval '9 days'", "now() - interval '5 days'");
    for (row, n) in [
        (format!("'signing', 'rotated', {nine}, {five}, NULL"), 1),
        (format!("'signing', 'active', {five}, NULL, NULL"), 0),
    ] {
        only_key(&pool, cli, &old, &row).await;
        let dry = run_op(&pool, &["strip-evidence-passages"]).await;
        let strips = format!("to_strip: {n}\n");
        assert!(dry.stdout.contains(&strips), "{row}: {}", dry.show());
        let held = format!("outside its window at the row's date: 1 (e.g. {id})\n");
        assert_eq!(dry.stdout.contains(&held), n == 0, "{row}: {}", dry.show());
    }
}

/// The last look before the commit is for what a row rests on, not only for its
/// verdict: a paper row that arrives and permits nothing still leaves the row to
/// strip, on another basis than the one confirmed, and the run stops.
#[sqlx::test(migrations = "../../migrations")]
async fn another_basis_that_arrives_before_the_commit_stops_the_run(pool: PgPool) {
    let dir = scratch();
    let (server, _, key_file) = signer(&pool, &dir, 100).await;
    let (cli, cli_key, _) = signer(&pool, &dir, 101).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "strip-late-basis").await;
    let claim = fixture::seed_public_claim(&pool, agent, "strip: late basis").await;
    guard(&pool, "DISABLE").await;
    let body = marker("W", GONE);
    let id = old_row(&pool, claim, (cli, &cli_key), GONE, "level_3", &body).await;
    guard(&pool, "ENABLE").await;
    let server = server.to_string();
    let manifest = dir.join("basis.jsonl");
    let mut args = vec!["strip-evidence-passages", "--apply", "--expect-count", "1"];
    args.extend(["--manifest-out", s(&manifest), "--reason", "test"]);
    args.extend(["--signing-key-file", s(&key_file), "--signer", &server]);
    let late = paper(&pool, GONE, "Late", Some("CC-BY-NC-4.0"), None);
    let run = stopped_before_the_commit(&pool, &args, &[id], late).await;
    let changed = "what 1 row(s) of this batch rest on changed while it ran";
    assert!(run.stdout.contains(changed), "{}", run.show());
    // It is still a row to strip, on what a new dry run shows.
    let dry = run_op(&pool, &["strip-evidence-passages"]).await;
    assert!(dry.stdout.contains("to_strip: 1\n"), "{}", dry.show());
}

/// For each reason a row is held the dry run says how many rows, which signers
/// they name and how many of each signer's keys are computable.
#[sqlx::test(migrations = "../../migrations")]
async fn the_dry_run_says_who_signed_what_it_holds(pool: PgPool) {
    use epigraph_crypto::did_key::keypair_from_name;
    let dir = scratch();
    let (agent, _) = fixture::seed_agent_with_group(&pool, "strip-signers").await;
    let claim = fixture::seed_public_claim(&pool, agent, "strip: signers").await;
    paper(&pool, CLOSED, "Closed", Some("CC-BY-NC-4.0"), None).await;
    let (own, own_key, _) = signer(&pool, &dir, 102).await;
    let (mixed, mixed_key, _) = signer(&pool, &dir, 103).await;
    let (declared, declared_key, _) = signer(&pool, &dir, 104).await;
    let (none, none_key, _) = signer(&pool, &dir, 105).await;
    for (id, kind) in [(declared, "seed-derived"), (none, "derived")] {
        sqlx::query("UPDATE agents SET key_kind = $2 WHERE id = $1")
            .bind(id)
            .bind(kind)
            .execute(&pool)
            .await
            .expect("key kind");
    }
    let loader = keypair_from_name("document-ingest-cli");
    let row = "'signing', 'revoked', now() - interval '1 day', NULL, 'replaced'";
    only_key(&pool, mixed, &loader, row).await;
    // Its own key a second time is not a second key.
    let row = "'signing', 'active', now() - interval '1 day', NULL, NULL";
    only_key(&pool, own, &own_key, row).await;

    guard(&pool, "DISABLE").await;
    let body = marker("T", CLOSED);
    for (by, key, n) in [
        (own, &loader, 3),
        (mixed, &own_key, 2),
        (declared, &declared_key, 1),
        (none, &none_key, 1),
        (mixed, &loader, 1),
    ] {
        for _ in 0..n {
            old_row(&pool, claim, (by, key), CLOSED, "level_1", &body).await;
        }
    }
    old_row(&pool, claim, (mixed, &mixed_key), CLOSED, "Page 1", PASSAGE).await;
    for _ in 0..2 {
        let id = old_row(&pool, claim, (own, &own_key), CLOSED, "level_1", &body).await;
        sqlx::query("UPDATE evidence SET signature = NULL, signer_id = NULL WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .expect("unsigned");
    }
    guard(&pool, "ENABLE").await;

    let dry = run_op(&pool, &["strip-evidence-passages"]).await;
    assert!(dry.stdout.contains("to_strip: 0\n"), "{}", dry.show());
    // What is printed under the reason, without the rows' own ids.
    let under = |reason: &str| -> Vec<String> {
        let mut lines = dry.stdout.lines();
        lines.find(|l| l.contains(reason)).expect(reason);
        let own = lines.take_while(|l| l.starts_with("    "));
        own.map(|l| l.trim().to_string()).collect()
    };
    let mixed_keys = "1 of 2 keys computable";
    let no_key = under("signed under no key of that agent: 6 (e.g. ");
    assert_eq!(no_key[0], "signers named: 3", "{}", dry.show());
    assert_eq!(
        no_key[1..3],
        [
            format!("{own}: 3 row(s), key not known to be computable"),
            format!("{mixed}: 2 row(s), {mixed_keys}"),
        ],
        "most rows first: {}",
        dry.show()
    );
    let keyless = [format!("{none}: 1 row(s), no signing key")];
    assert_eq!(no_key[3..], keyless, "{}", dry.show());
    let unnamed = "whose signer --bare-signer does not name: 1 (e.g. ";
    let mixed_own = format!("{mixed_keys}; 1 proven by only the agent's own key");
    for (reason, who, keys) in [
        (
            "a key anyone can compute: 1 (e.g. ",
            declared,
            "key computable",
        ),
        ("or a former default: 1 (e.g. ", mixed, mixed_keys),
        (unnamed, mixed, mixed_own.as_str()),
    ] {
        let want = vec![
            "signers named: 1".to_string(),
            format!("{who}: 1 row(s), {keys}"),
        ];
        assert_eq!(under(reason), want, "{reason}: {}", dry.show());
    }
    assert_eq!(
        under("its signer's: unsigned: 2 (e.g. "),
        ["signers named: 0", "no signer: 2 row(s)"],
        "{}",
        dry.show()
    );
}

/// The signers of the rows to strip, and those only waiting to be named, are
/// shown with what the operator chooses by: their rows, their keys, and whether
/// an enrolled key proved them or only the agent's own. The confirmation covers
/// which it was.
#[sqlx::test(migrations = "../../migrations")]
async fn the_dry_run_says_what_proves_the_signers_it_would_strip(pool: PgPool) {
    let dir = scratch();
    let (agent, _) = fixture::seed_agent_with_group(&pool, "strip-proofs").await;
    let claim = fixture::seed_public_claim(&pool, agent, "strip: proofs").await;
    paper(&pool, CLOSED, "Closed", Some("CC-BY-NC-4.0"), None).await;
    let (own, own_key, _) = signer(&pool, &dir, 110).await;
    let (both, both_key, _) = signer(&pool, &dir, 111).await;
    let (legacy, _, _) = signer(&pool, &dir, 112).await;
    let enrolled_key = AgentSigner::from_bytes(&[113; 32]).unwrap();
    let old_key = AgentSigner::from_bytes(&[114; 32]).unwrap();
    let since = "now() - interval '1 day', NULL, NULL";
    let signing = format!("'signing', 'active', {since}");
    only_key(&pool, both, &enrolled_key, &signing).await;
    let recorded = format!("'identity-legacy', 'active', {since}");
    only_key(&pool, legacy, &old_key, &recorded).await;
    guard(&pool, "DISABLE").await;
    let body = marker("T", CLOSED);
    for (by, key, n) in [
        (own, &own_key, 1),
        (both, &enrolled_key, 3),
        (both, &both_key, 1),
        (legacy, &old_key, 2),
    ] {
        for _ in 0..n {
            old_row(&pool, claim, (by, key), CLOSED, "level_1", &body).await;
        }
    }
    guard(&pool, "ENABLE").await;
    let known = "key not known to be computable";
    let lines = |own_proof: &str| {
        [
            format!("{both}: 4 row(s), {known}; 3 proven by an enrolled key; 1 proven by only"),
            format!("{legacy}: 2 row(s), {known}; 2 proven by only the agent's own key"),
            format!("{own}: 1 row(s), {known}; 1 proven by {own_proof}"),
        ]
    };
    let under = |dry: &Run, reason: &str| -> Vec<String> {
        let mut lines = dry.stdout.lines();
        lines.find(|l| l.contains(reason)).expect(reason);
        let rows = lines.filter(|l| l.contains(" proven by ")).take(3);
        rows.map(|l| l.trim().to_string()).collect()
    };
    let shows = |dry: &Run, reason: &str, own_proof: &str| {
        let found = under(dry, reason);
        assert_eq!(found.len(), 3, "{}", dry.show());
        for (line, want) in found.iter().zip(lines(own_proof)) {
            assert!(line.starts_with(&want), "{want:?}: {}", dry.show());
        }
    };
    let strip = ["strip-evidence-passages"];
    let own_only = "only the agent's own key";
    let unnamed = run_as_given(&pool, &strip).await;
    shows(&unnamed, "--marker-signer does not name: 7", own_only);
    let named = run_op(&pool, &strip).await;
    assert!(named.stdout.contains("to_strip: 7\n"), "{}", named.show());
    shows(&named, "by the signer replaced:", own_only);
    // The one's own key, enrolled since: the same rows and signatures.
    only_key(&pool, own, &own_key, &signing).await;
    let since = run_op(&pool, &strip).await;
    shows(&since, "by the signer replaced:", "an enrolled key");
    assert_ne!(digest(&since), digest(&named));
}

/// The confirmation is of the rows the dry run showed, not of how many: one
/// licensed and another no longer licensed since leaves the count as it was.
#[sqlx::test(migrations = "../../migrations")]
async fn an_apply_on_other_rows_than_the_dry_run_showed_is_refused(pool: PgPool) {
    let dir = scratch();
    let (closed, open, args) = two_rows(&pool, &dir, 63).await;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let unconfirmed = run_op(&pool, &args).await;
    assert_eq!(unconfirmed.code, 1, "{}", unconfirmed.show());
    assert!(
        unconfirmed.stderr.contains("needs --confirm-strip"),
        "{}",
        unconfirmed.show()
    );
    let args = confirm(&pool, &args).await;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let before = (whole(&pool, closed).await, whole(&pool, open).await);
    licence(&pool, CLOSED, "CC-BY-4.0").await;
    licence(&pool, OPEN, "CC-BY-NC-4.0").await;
    let run = run_op(&pool, &args).await;
    assert_eq!(run.code, 1, "{}", run.show());
    assert!(run.stdout.contains("to_strip: 1\n"), "{}", run.show());
    assert!(
        run.stderr.contains("--confirm-strip is not"),
        "{}",
        run.show()
    );
    let after = (whole(&pool, closed).await, whole(&pool, open).await);
    assert_eq!(after, before);
    assert!(!dir.join("race.jsonl").exists());
}

/// Two rows of one text differ only in their ids, and the confirmation is of
/// the one the dry run showed.
#[sqlx::test(migrations = "../../migrations")]
async fn an_apply_on_a_twin_of_the_row_the_dry_run_showed_is_refused(pool: PgPool) {
    let dir = scratch();
    let (server, _, key_file) = signer(&pool, &dir, 75).await;
    let (cli, cli_key, _) = signer(&pool, &dir, 76).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "strip-twin").await;
    paper(&pool, CLOSED, "Closed", None, None).await;
    paper(&pool, OPEN, "Work", Some("CC0"), None).await;
    let mut twins = Vec::new();
    guard(&pool, "DISABLE").await;
    for n in 0..2 {
        let claim = fixture::seed_public_claim(&pool, agent, &format!("strip: twin {n}")).await;
        let body = marker("T", CLOSED);
        let id = old_row(&pool, claim, (cli, &cli_key), CLOSED, "level_3", &body).await;
        twins.push((claim, id));
    }
    guard(&pool, "ENABLE").await;
    // A licensed work asserting its claim holds the second.
    asserts(&pool, twins[1].0, OPEN).await;
    let (manifest, server) = (dir.join("twin.jsonl"), server.to_string());
    let mut args = vec!["strip-evidence-passages", "--apply", "--expect-count", "1"];
    args.extend(["--manifest-out", s(&manifest), "--reason", "test"]);
    args.extend(["--signing-key-file", s(&key_file), "--signer", &server]);
    let args = confirm(&pool, &args).await;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    // Now it holds the first instead.
    sqlx::query("DELETE FROM edges WHERE target_id = $1 AND relationship = 'asserts'")
        .bind(twins[1].0)
        .execute(&pool)
        .await
        .expect("drop the assertion");
    asserts(&pool, twins[0].0, OPEN).await;
    let before = whole(&pool, twins[1].1).await;
    let run = run_op(&pool, &args).await;
    assert_eq!(run.code, 1, "{}", run.show());
    assert!(run.stdout.contains("to_strip: 1\n"), "{}", run.show());
    assert!(
        run.stderr.contains("--confirm-strip is not"),
        "{}",
        run.show()
    );
    assert_eq!(whole(&pool, twins[1].1).await, before);
}

/// The confirmation is also of what each strip rests on, when the new body
/// cannot say it: a public row under a group's paper names no licence. So a
/// licence cleared or reworded, a re-keyed paper, a new asserting paper and a
/// row another agent signed are each refused.
#[sqlx::test(migrations = "../../migrations")]
async fn an_apply_on_another_basis_than_the_dry_run_showed_is_refused(pool: PgPool) {
    let dir = scratch();
    let (server, _, key_file) = signer(&pool, &dir, 85).await;
    let (cli, cli_key, _) = signer(&pool, &dir, 86).await;
    let (other, other_key, _) = signer(&pool, &dir, 87).await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "strip-basis").await;
    let claim = fixture::seed_public_claim(&pool, agent, "strip: basis").await;
    let quiet = Some("CC-BY-NC-4.0");
    paper(&pool, PRIVATE, GROUP_TITLE, quiet, Some(group)).await;
    paper(&pool, CLOSED, "Quiet", None, Some(group)).await;
    paper(&pool, OPEN, "Asserting", None, Some(group)).await;
    guard(&pool, "DISABLE").await;
    let body = marker("W", PRIVATE);
    let first = old_row(&pool, claim, (cli, &cli_key), PRIVATE, "level_3", &body).await;
    let body = marker("W", CLOSED);
    old_row(&pool, claim, (cli, &cli_key), CLOSED, "level_3", &body).await;
    guard(&pool, "ENABLE").await;
    let (manifest, server) = (dir.join("basis.jsonl"), server.to_string());
    let mut args = vec!["strip-evidence-passages", "--apply", "--expect-count", "2"];
    args.extend(["--manifest-out", s(&manifest), "--reason", "test"]);
    args.extend(["--signing-key-file", s(&key_file), "--signer", &server]);
    let assert_paper = format!(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         SELECT id, 'paper', '{claim}', 'claim', 'asserts' FROM papers WHERE doi = '{OPEN}'"
    );
    let signature = |key: &AgentSigner| {
        let hash = blake3::hash(marker("W", PRIVATE).as_bytes());
        hex::encode(key.sign_entity(SignedEntity::Evidence, hash.as_bytes()))
    };
    let resign = format!(
        "UPDATE evidence SET signer_id = '{other}', signature = decode('{}', 'hex') \
          WHERE id = '{first}'",
        signature(&other_key)
    );
    let of = |set: &str, doi: &str| format!("UPDATE papers SET {set} WHERE doi = '{doi}'");
    for act in [
        of("licence = 'CC-BY-NC-ND-4.0'", PRIVATE),
        of("licence = NULL", PRIVATE),
        of("doi = '10.5555/other-key'", PRIVATE),
        of("licence = 'CC-BY-NC-4.0'", CLOSED),
        of("licence = NULL", CLOSED),
        assert_paper,
        of("licence = 'CC-BY-NC-4.0'", OPEN),
        resign,
    ] {
        let confirmed = confirm(&pool, &args).await;
        let confirmed: Vec<&str> = confirmed.iter().map(String::as_str).collect();
        sqlx::query(&act).execute(&pool).await.expect("the act");
        let run = run_op(&pool, &confirmed).await;
        assert_eq!(run.code, 1, "{act}: {}", run.show());
        assert!(
            run.stdout.contains("to_strip: 2\n"),
            "{act}: {}",
            run.show()
        );
        assert!(
            run.stderr.contains("--confirm-strip is not"),
            "{act}: {}",
            run.show()
        );
        assert!(!manifest.exists(), "{act}");
    }
}

/// So is each batch: a licence reworded while the first batch waits leaves its
/// row for a run that was shown it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_basis_that_changes_while_a_run_waits_leaves_the_row(pool: PgPool) {
    let dir = scratch();
    let (closed, _, args) = two_rows(&pool, &dir, 88).await;
    let (_, group) = fixture::seed_agent_with_group(&pool, "strip-basis-late").await;
    sqlx::query(
        "UPDATE papers SET licence = NULL, visibility = 'group', owner_group_id = $1 \
          WHERE doi = $2",
    )
    .bind(group)
    .bind(CLOSED)
    .execute(&pool)
    .await
    .expect("a group's paper");
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let args = confirm(&pool, &args).await;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let before = whole(&pool, closed).await;
    let mut holder = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM evidence WHERE id = $1 FOR UPDATE")
        .bind(closed)
        .execute(&mut *holder)
        .await
        .unwrap();
    let act = licence(&pool, CLOSED, "CC-BY-NC-4.0");
    let done = run_op_blocked_by(&pool, &args, holder, act).await;
    assert_eq!(done.code, 0, "{}", done.show());
    assert!(done.stdout.contains("APPLIED: 0 row(s)"), "{}", done.show());
    assert_eq!(whole(&pool, closed).await, before);
}

/// Another body on a row, signed by the same agent.
async fn rewrite(db: impl sqlx::PgExecutor<'_>, id: Uuid, by: &AgentSigner, body: &str) {
    let hash = blake3::hash(body.as_bytes());
    sqlx::query(
        "UPDATE evidence SET raw_content = $2, content_hash = $3, signature = $4 WHERE id = $1",
    )
    .bind(id)
    .bind(body)
    .bind(hash.as_bytes().to_vec())
    .bind(
        by.sign_entity(SignedEntity::Evidence, hash.as_bytes())
            .to_vec(),
    )
    .execute(db)
    .await
    .expect("rewrite the body");
}

/// A confirmed row whose text is another by the time its batch has it, before
/// or while the batch waits for its lock, keeps the text nobody confirmed. So
/// does a text rewritten between the dry run and the apply.
#[sqlx::test(migrations = "../../migrations")]
async fn a_text_the_dry_run_did_not_show_is_kept(pool: PgPool) {
    let dir = scratch();
    let (first, second, args) = two_rows(&pool, &dir, 73).await;
    licence(&pool, OPEN, "CC-BY-NC-4.0").await;
    let mut args: Vec<&str> = args.iter().map(String::as_str).collect();
    let count = args.iter().position(|a| *a == "1").expect("the count");
    args[count] = "2";
    let args = confirm(&pool, &args).await;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let other = |doi| marker("T", doi).replace("prose", "PROSE");
    // The signer of the two rows.
    let by = AgentSigner::from_bytes(&[74; 32]).unwrap();
    // Rewriting a passage is what the live guard refuses, so it is off.
    guard(&pool, "DISABLE").await;
    let mut holder = pool.begin().await.unwrap();
    rewrite(&mut *holder, first, &by, &other(CLOSED)).await;
    let done = run_op_blocked_by(&pool, &args, holder, async {
        rewrite(&pool, second, &by, &other(OPEN)).await;
    })
    .await;
    assert_eq!(done.code, 0, "{}", done.show());
    assert!(done.stdout.contains("APPLIED: 0 row(s)"), "{}", done.show());
    assert!(
        done.stdout
            .contains("2 row(s) became strippable or changed"),
        "{}",
        done.show()
    );
    for (id, doi) in [(first, CLOSED), (second, OPEN)] {
        assert_eq!(whole(&pool, id).await["raw_content"], other(doi));
    }
    // The same digest against the rewritten texts.
    std::fs::remove_file(dir.join("race.jsonl")).unwrap();
    let stale = run_op(&pool, &args).await;
    assert_eq!(stale.code, 1, "{}", stale.show());
    assert!(
        stale.stderr.contains("--confirm-strip is not"),
        "{}",
        stale.show()
    );
}

/// Hold an applied run at its audit insert, after its rows are locked, judged
/// and written, while `meanwhile` runs. It must then stop, all rows as before.
async fn stopped_before_the_commit(
    pool: &PgPool,
    args: &[&str],
    ids: &[Uuid],
    meanwhile: impl std::future::Future<Output = ()>,
) -> Run {
    let args = [args, &["--lock-timeout", "60s"]].concat();
    let args = confirm(pool, &args).await;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut before = Vec::new();
    for id in ids {
        before.push(whole(pool, *id).await);
    }
    let mut holder = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE security_events IN SHARE MODE")
        .execute(&mut *holder)
        .await
        .unwrap();
    let run = run_op_blocked_by(pool, &args, holder, meanwhile).await;
    assert_eq!(run.code, 2, "{}", run.show());
    assert!(run.stdout.contains("APPLIED: 0 row(s)"), "{}", run.show());
    for (id, before) in ids.iter().zip(before) {
        assert_eq!(whole(pool, *id).await, before);
    }
    run
}

/// A licence that arrives after a batch has read the licences and written its
/// rows still keeps them: on a paper under the DOI in either spelling, on one
/// asserting the claim, or in a write not yet committed.
#[sqlx::test(migrations = "../../migrations")]
async fn a_licence_that_arrives_before_the_commit_is_honoured(pool: PgPool) {
    let dir = scratch();
    let (server, _, key_file) = signer(&pool, &dir, 90).await;
    let (cli, cli_key, _) = signer(&pool, &dir, 91).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "strip-late").await;
    let claim = fixture::seed_public_claim(&pool, agent, "strip: late").await;
    paper(&pool, CLOSED, "Closed", None, None).await;
    paper(&pool, OPEN, "Open", Some("CC0"), None).await;
    guard(&pool, "DISABLE").await;
    let mut ids = Vec::new();
    for doi in [GONE, CLOSED] {
        let body = marker("W", doi);
        ids.push(old_row(&pool, claim, (cli, &cli_key), doi, "level_3", &body).await);
    }
    guard(&pool, "ENABLE").await;
    let server = server.to_string();
    let changed = |n: u8| format!("what {n} row(s) of this batch rest on changed while it ran");

    let drop_late = "DELETE FROM papers WHERE title = 'Late'";
    let respelt = format!("https://doi.org/{CLOSED}");
    for (n, doi) in [(0, GONE), (1, &respelt)] {
        let manifest = dir.join(format!("paper-{n}.jsonl"));
        let mut args = vec!["strip-evidence-passages", "--apply", "--expect-count", "2"];
        args.extend(["--manifest-out", s(&manifest), "--reason", "test"]);
        args.extend(["--signing-key-file", s(&key_file), "--signer", &server]);
        let late = paper(&pool, doi, "Late", Some("CC-BY-4.0"), None);
        let run = stopped_before_the_commit(&pool, &args, &ids, late).await;
        assert!(run.stdout.contains(&changed(1)), "{doi}: {}", run.show());
        let lines = std::fs::read_to_string(&manifest).unwrap();
        assert_eq!(lines.lines().count(), 1, "the header only: {lines}");
        sqlx::query(drop_late).execute(&pool).await.unwrap();
    }

    let manifest = dir.join("open.jsonl");
    let mut args = vec!["strip-evidence-passages", "--apply", "--expect-count", "2"];
    args.extend(["--manifest-out", s(&manifest), "--reason", "test"]);
    args.extend(["--signing-key-file", s(&key_file), "--signer", &server]);
    let mut ingest = pool.begin().await.unwrap();
    let late = asserts(&mut *ingest, claim, OPEN);
    let run = stopped_before_the_commit(&pool, &args, &ids, late).await;
    assert!(
        run.stdout.contains("1 other session(s) have an open write"),
        "{}",
        run.show()
    );
    ingest.rollback().await.unwrap();

    let manifest = dir.join("edge.jsonl");
    let mut args = vec!["strip-evidence-passages", "--apply", "--expect-count", "2"];
    args.extend(["--manifest-out", s(&manifest), "--reason", "test"]);
    args.extend(["--signing-key-file", s(&key_file), "--signer", &server]);
    let late = asserts(&pool, claim, OPEN);
    let run = stopped_before_the_commit(&pool, &args, &ids, late).await;
    assert!(run.stdout.contains(&changed(2)), "{}", run.show());
}

/// An ingest that has written a licensed paper asserting the claim, and not
/// committed, is invisible to the licence check: the batch must not go on.
#[sqlx::test(migrations = "../../migrations")]
async fn an_open_write_on_the_papers_or_edges_stops_the_run(pool: PgPool) {
    let dir = scratch();
    let work = "urn:epigraph:doc:split-w-0011223344556677";
    let (server, _, key_file) = signer(&pool, &dir, 70).await;
    let (cli, cli_key, _) = signer(&pool, &dir, 71).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "strip-open-write").await;
    let claim = fixture::seed_public_claim(&pool, agent, "strip: open write").await;
    paper(&pool, work, "Work", Some("CC-BY-NC-4.0"), None).await;
    paper(&pool, OPEN, "Open", Some("CC0"), None).await;
    asserts(&pool, claim, work).await;
    guard(&pool, "DISABLE").await;
    let body = marker("W", "unknown");
    let id = old_row(&pool, claim, (cli, &cli_key), "unknown", "level_3", &body).await;
    guard(&pool, "ENABLE").await;
    let (manifest, server) = (dir.join("open.jsonl"), server.to_string());
    let mut args = vec!["strip-evidence-passages", "--apply", "--expect-count", "1"];
    args.extend(["--manifest-out", s(&manifest), "--reason", "test"]);
    args.extend(["--signing-key-file", s(&key_file), "--signer", &server]);
    let before = whole(&pool, id).await;

    let mut ingest = pool.begin().await.unwrap();
    asserts(&mut *ingest, claim, OPEN).await;
    let run = apply_op(&pool, &args).await;
    assert_eq!(run.code, 2, "{}", run.show());
    assert!(
        run.stdout.contains("1 other session(s) have an open write"),
        "{}",
        run.show()
    );
    assert_eq!(whole(&pool, id).await, before);
    ingest.commit().await.unwrap();
    let dry = run_op(&pool, &["strip-evidence-passages"]).await;
    assert!(dry.stdout.contains("to_strip: 0\n"), "{}", dry.show());
}

/// An act that has a claim and its evidence and goes on to the claim's edges
/// and the papers asserting it, as one that publicizes the claim does, must not
/// meet a batch coming the other way.
#[sqlx::test(migrations = "../../migrations")]
async fn a_batch_waits_for_an_act_that_takes_evidence_then_edges_then_papers(pool: PgPool) {
    let dir = scratch();
    let (closed, _, args) = two_rows(&pool, &dir, 92).await;
    let claim: Uuid = sqlx::query_scalar("SELECT claim_id FROM evidence WHERE id = $1")
        .bind(closed)
        .fetch_one(&pool)
        .await
        .unwrap();
    asserts(&pool, claim, CLOSED).await;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let args = confirm(&pool, &args).await;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut act = pool.begin().await.unwrap();
    for (sql, id) in [
        (
            "SELECT 1 FROM claims WHERE id = $1 FOR NO KEY UPDATE",
            claim,
        ),
        ("SELECT 1 FROM evidence WHERE id = $1 FOR UPDATE", closed),
    ] {
        sqlx::query(sql).bind(id).execute(&mut *act).await.unwrap();
    }
    let then = [
        "UPDATE edges SET source_id = source_id WHERE source_type = 'paper'",
        "SELECT 1 FROM papers ORDER BY id FOR UPDATE",
    ];
    let done = run_op_blocked_then(&pool, &args, act, async {}, &then).await;
    assert_eq!(done.code, 0, "{}", done.show());
    assert!(done.stdout.contains("APPLIED: 1 row(s)"), "{}", done.show());
}
