//! Previews cut from claim text end on a character boundary, whatever the
//! text: `ingest_git --dry-run`, `ingest_literature --dry-run` and
//! `analyze_graph`, each driven as the real binary with a multi-byte
//! character lying across the byte where the preview is cut.
//! (`dekg conflict list` has the same test in `dekg_http_commands.rs`.)

mod viewer_fixture;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use sqlx::PgPool;
use uuid::Uuid;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("preview-non-ascii-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

fn show(out: &Output) -> String {
    format!(
        "exit={:?}\n--- stdout\n{}\n--- stderr\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn git(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["-c", "user.name=T", "-c", "user.email=t@example.com"])
        .args(args)
        .output()
        .expect("run git");
    assert!(out.status.success(), "git {args:?}: {}", show(&out));
}

/// `ascii` bytes of text, then a run of two-byte characters: a cut at any
/// byte `ascii + odd` is inside a character.
fn text_with_wide_run_after(ascii: usize) -> String {
    format!("{}{}", "a".repeat(ascii), "\u{e9}".repeat(20))
}

#[test]
fn ingest_git_dry_run_previews_a_non_ascii_claim() {
    let dir = TempDir::new();
    git(&dir.0, &["init", "-q"]);
    // The claim content is the subject; whatever prefix it carries, one of
    // the two subjects puts byte 77 inside a character.
    for ascii in [40, 41] {
        let subject = text_with_wide_run_after(ascii);
        git(&dir.0, &["commit", "-q", "--allow-empty", "-m", &subject]);
    }
    let out = Command::new(env!("CARGO_BIN_EXE_ingest_git"))
        .args(["--dry-run", "--repo"])
        .arg(&dir.0)
        .env("RUST_LOG", "warn")
        .current_dir(&dir.0)
        .output()
        .expect("run ingest_git");
    assert!(out.status.success(), "{}", show(&out));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Packet 2:"), "{}", show(&out));
    assert!(stdout.contains("Dry run complete"), "{}", show(&out));
}

#[test]
fn ingest_literature_dry_run_previews_a_non_ascii_claim() {
    let dir = TempDir::new();
    let input = dir.0.join("extraction.json");
    let claim = |ascii: usize| {
        serde_json::json!({
            "statement": text_with_wide_run_after(ascii),
            "page": 1, "section": null, "confidence": 0.9,
            "supporting_text": "Measured.",
        })
    };
    let body = serde_json::json!({
        "source": {"doi": "10.1000/preview", "title": "T", "authors": ["A"], "journal": null},
        "claims": [claim(60), claim(61)],
        "extraction_metadata": {"extractor_version": "1", "model_used": null},
    });
    std::fs::write(&input, body.to_string()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ingest_literature"))
        .args(["--dry-run", "--input"])
        .arg(&input)
        .current_dir(&dir.0)
        .output()
        .expect("run ingest_literature");
    assert!(out.status.success(), "{}", show(&out));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("Packet 2:"),
        "{}",
        show(&out)
    );
}

/// A supports B supports C: the report samples the transitive support and
/// labels both of its ends.
#[sqlx::test(migrations = "../../migrations")]
async fn analyze_graph_labels_a_non_ascii_claim(pool: PgPool) {
    let (agent, _) = viewer_fixture::seed_agent_with_group(&pool, "preview").await;
    let mut ids = Vec::new();
    for tail in ["one", "two", "three"] {
        let content = format!("{} {tail}", text_with_wide_run_after(60));
        ids.push(viewer_fixture::seed_public_claim(&pool, agent, &content).await);
    }
    for pair in ids.windows(2) {
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, 'claim', $2, 'claim', 'supports')",
        )
        .bind(pair[0])
        .bind(pair[1])
        .execute(&pool)
        .await
        .expect("seed supports edge");
    }
    let url = viewer_fixture::database_url_for(&pool).await;
    let out = Command::new(env!("CARGO_BIN_EXE_analyze_graph"))
        .env("DATABASE_URL", &url)
        .env("MAINTENANCE_DATABASE_URL", &url)
        .current_dir(std::env::temp_dir())
        .output()
        .expect("run analyze_graph");
    assert!(out.status.success(), "{}", show(&out));
    assert!(
        String::from_utf8_lossy(&out.stdout)
            .contains(&format!("[{}] aaa", &ids[0].to_string()[..8])),
        "the report labels the claim\n{}",
        show(&out)
    );
}
