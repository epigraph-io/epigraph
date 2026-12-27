//! Every `ClaimRepository` reader and writer that returns a `Claim` returns the
//! row's STORED `content_hash`, `signature`, signer key, `is_current` and
//! `supersedes` (backlog `cb9f050b`).
//!
//! Before this, those `Claim`s were built by `claim_from_row`, which recomputed
//! `content_hash` from the body, set `public_key = [0; 32]`, `signature = None`,
//! `is_current = true` and `supersedes = None` whatever the row held. Only the
//! two single-claim readers post-fixed the values. So a create read back a
//! different digest from the one it wrote, a signed row listed as unsigned, and
//! a dedup hit on a retired row reported it current.
//!
//! Hermetic `#[sqlx::test]` databases. Every arm compares the returned `Claim`
//! with the columns read back by plain SQL, and first checks that the stored
//! values differ from the old placeholders, so the comparison cannot pass by
//! coincidence.

#[path = "viewer_fixture.rs"]
mod fixture;
mod source_files;

use epigraph_core::{AgentId, Claim, ClaimId, TenancyDecl, TraceId, TruthValue};
use epigraph_crypto::{AgentSigner, ContentHasher, SignedEntity};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ClaimListFilter, ClaimRepository, CreatedWindow, LabelQuery};
use sqlx::PgPool;
use uuid::Uuid;

/// What the `claims` row holds, read without the repository.
#[derive(Debug, sqlx::FromRow)]
struct Stored {
    content: String,
    content_hash: Vec<u8>,
    signature: Option<Vec<u8>>,
    signer_key: Option<Vec<u8>>,
    is_current: bool,
    supersedes: Option<Uuid>,
}

async fn stored(pool: &PgPool, id: Uuid) -> Stored {
    sqlx::query_as::<_, Stored>(
        "SELECT c.content, c.content_hash, c.signature, a.public_key AS signer_key, \
                COALESCE(c.is_current, true) AS is_current, c.supersedes \
         FROM claims c LEFT JOIN agents a ON a.id = c.signer_id WHERE c.id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("read the stored row")
}

/// Every field on which the returned `Claim` differs from the stored row, one
/// line each, so a reader test can report all its arms at once.
fn mismatches(what: &str, claim: &Claim, row: &Stored) -> Vec<String> {
    let mut out = Vec::new();
    if claim.content_hash.as_slice() != row.content_hash.as_slice() {
        out.push(format!(
            "{what}: content_hash is not the stored column, not blake3(content)"
        ));
    }
    if claim.signature.map(|s| s.to_vec()) != row.signature {
        out.push(format!("{what}: signature is not the stored column"));
    }
    let want_key = row.signer_key.clone().unwrap_or_else(|| vec![0u8; 32]);
    if claim.public_key.to_vec() != want_key {
        out.push(format!(
            "{what}: public_key is not the signer's agents.public_key"
        ));
    }
    if claim.is_current != row.is_current {
        out.push(format!(
            "{what}: is_current {} but the row holds {}",
            claim.is_current, row.is_current
        ));
    }
    if claim.supersedes.map(|s| s.as_uuid()) != row.supersedes {
        out.push(format!("{what}: supersedes is not the stored column"));
    }
    out
}

/// The returned `Claim` carries exactly the row's stored values.
fn assert_is_the_row(what: &str, claim: &Claim, row: &Stored) {
    let bad = mismatches(what, claim, row);
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// An agent whose registered key is `signer`'s, with its personal group.
async fn seed_signing_agent(pool: &PgPool, label: &str, signer: &AgentSigner) -> (Uuid, Uuid) {
    let (agent, group) = fixture::seed_agent_with_group(pool, label).await;
    sqlx::query("UPDATE agents SET public_key = $2 WHERE id = $1")
        .bind(agent)
        .bind(signer.public_key().as_slice())
        .execute(pool)
        .await
        .expect("register the signer's key");
    (agent, group)
}

/// A claim signed the way the MCP write path signs one: a v1 claim-tagged
/// signature over `blake3(content)`, which is what the store gate keeps.
fn signed_claim(content: &str, author: Uuid, signer: &AgentSigner) -> Claim {
    let mut claim = Claim::new(
        content.to_string(),
        AgentId::from_uuid(author),
        signer.public_key(),
        TruthValue::new(0.7).expect("truth"),
    );
    claim.content_hash = ContentHasher::hash(content.as_bytes());
    claim.signature = Some(signer.sign_entity(SignedEntity::Claim, &claim.content_hash));
    claim
}

#[sqlx::test(migrations = "../../migrations")]
async fn create_strict_signed_returns_the_signature_and_key_it_stored(pool: PgPool) {
    let signer = AgentSigner::from_bytes(&[0x5a; 32]).expect("signer");
    let (agent, group) = seed_signing_agent(&pool, "row-projection-strict", &signer).await;
    let claim = signed_claim("a strictly created signed claim", agent, &signer);

    let mut conn = pool.acquire().await.expect("acquire");
    let created = ClaimRepository::create_strict_signed(
        &mut conn,
        &claim,
        TenancyDecl::public(group),
        Some(agent),
    )
    .await
    .expect("create_strict_signed");
    drop(conn);

    let row = stored(&pool, claim.id.as_uuid()).await;
    assert!(
        row.signature.is_some() && row.signer_key.is_some(),
        "calibration: the gate stored the signature and signer"
    );
    assert_is_the_row("create_strict_signed", &created, &row);
}

#[sqlx::test(migrations = "../../migrations")]
async fn create_signed_conn_returns_the_signature_and_key_it_stored(pool: PgPool) {
    let signer = AgentSigner::from_bytes(&[0x5b; 32]).expect("signer");
    let (agent, group) = seed_signing_agent(&pool, "row-projection-create", &signer).await;
    let claim = signed_claim("a deduplicated create, signed", agent, &signer);

    let mut conn = pool.acquire().await.expect("acquire");
    let (created, inserted) = ClaimRepository::create_signed_reporting_conn(
        &mut conn,
        &claim,
        TenancyDecl::public(group),
        Some(agent),
        None,
    )
    .await
    .expect("create_signed_reporting_conn");
    drop(conn);
    assert!(inserted, "calibration: this call inserted the row");

    let row = stored(&pool, claim.id.as_uuid()).await;
    assert!(
        row.signature.is_some(),
        "calibration: the gate stored the signature"
    );
    assert_is_the_row("create_signed_reporting_conn (insert)", &created, &row);
}

/// A dedup HIT returns the existing row, and the existing row is retired: the
/// create path must say so, not report it current.
#[sqlx::test(migrations = "../../migrations")]
async fn a_create_dedup_hit_returns_the_existing_rows_state(pool: PgPool) {
    let signer = AgentSigner::from_bytes(&[0x5c; 32]).expect("signer");
    let (agent, group) = seed_signing_agent(&pool, "row-projection-dedup", &signer).await;
    let content = "a claim written twice, retired in between";
    let first = signed_claim(content, agent, &signer);

    let mut conn = pool.acquire().await.expect("acquire");
    ClaimRepository::create_signed_conn(&mut conn, &first, TenancyDecl::public(group), Some(agent))
        .await
        .expect("first create");
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(first.id.as_uuid())
        .execute(&pool)
        .await
        .expect("retire the first row");

    let again = Claim::new(
        content.to_string(),
        AgentId::from_uuid(agent),
        [0u8; 32],
        TruthValue::new(0.4).expect("truth"),
    );
    let hit = ClaimRepository::create_conn(&mut conn, &again, TenancyDecl::public(group))
        .await
        .expect("second create");
    drop(conn);

    assert_eq!(hit.id, first.id, "calibration: the second create was a hit");
    let row = stored(&pool, first.id.as_uuid()).await;
    assert!(!row.is_current && row.signature.is_some(), "calibration");
    assert_is_the_row("create_conn (dedup hit)", &hit, &row);
}

/// `batch_create` hands back what its `RETURNING` read from the rows it wrote.
#[sqlx::test(migrations = "../../migrations")]
async fn batch_create_returns_the_stored_rows(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "row-projection-batch").await;
    let claims: Vec<Claim> = ["batch row one", "batch row two"]
        .iter()
        .map(|c| {
            Claim::new(
                (*c).to_string(),
                AgentId::from_uuid(agent),
                [0u8; 32],
                TruthValue::new(0.5).expect("truth"),
            )
        })
        .collect();
    let created = ClaimRepository::batch_create(&pool, &claims, TenancyDecl::public(group))
        .await
        .expect("batch_create");
    assert_eq!(created.len(), 2);
    for c in &created {
        let row = stored(&pool, c.id.as_uuid()).await;
        assert_is_the_row("batch_create", c, &row);
    }
}

/// Overwrite `id`'s crypto columns with values no placeholder can equal: a
/// digest that is not `blake3(content)` (derived from `salt`, so two rows
/// differ), a 64-byte signature with `signer` as its signer, and `supersedes`.
/// Returns the digest.
async fn diverge(
    pool: &PgPool,
    id: Uuid,
    signer: Uuid,
    supersedes: Option<Uuid>,
    salt: u8,
) -> Vec<u8> {
    let hash: Vec<u8> = (0u8..32).map(|i| i.wrapping_mul(7) ^ salt).collect();
    let sig: Vec<u8> = (0u8..64).map(|i| i ^ salt.rotate_left(3)).collect();
    sqlx::query(
        "UPDATE claims SET content_hash = $2, signature = $3, signer_id = $4, \
                           supersedes = $5, labels = ARRAY['row-projection'] \
         WHERE id = $1",
    )
    .bind(id)
    .bind(&hash)
    .bind(&sig)
    .bind(signer)
    .bind(supersedes)
    .execute(pool)
    .await
    .expect("diverge the row from the placeholders");

    let row = stored(pool, id).await;
    assert_ne!(
        row.content_hash,
        ContentHasher::hash(row.content.as_bytes()).to_vec(),
        "calibration: the stored digest is not the recomputed one"
    );
    assert!(row.signature.is_some() && row.signer_key.is_some());
    assert_eq!(row.supersedes, supersedes);
    hash
}

/// One public row whose stored crypto and retirement state differ from every
/// placeholder: a digest that is not `blake3(content)`, a 64-byte signature with
/// a signer, a `supersedes` link to a retired predecessor, and a label.
async fn seed_divergent_row(pool: &PgPool) -> (Uuid, Uuid, Vec<u8>) {
    let (agent, _) = fixture::seed_agent_with_group(pool, "row-projection-reader").await;
    let old = fixture::seed_public_claim(pool, agent, "the projection predecessor claim").await;
    let id = fixture::seed_public_claim(pool, agent, "the projection reader target claim").await;
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(old)
        .execute(pool)
        .await
        .expect("retire the predecessor");
    let hash = diverge(pool, id, agent, Some(old), 0xa5).await;
    (agent, id, hash)
}

fn find(what: &str, claims: &[Claim], id: Uuid) -> Claim {
    claims
        .iter()
        .find(|c| c.id.as_uuid() == id)
        .cloned()
        .unwrap_or_else(|| panic!("calibration: {what} returned the seeded row"))
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_reader_returns_the_stored_columns(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let (agent, id, hash) = seed_divergent_row(&pool).await;
    let row = stored(&pool, id).await;
    let label = vec!["row-projection".to_string()];
    // Every arm runs before anything is asserted, so a red run names every
    // reader that returns a field it did not read, not only the first.
    let mut bad: Vec<String> = Vec::new();

    let got = ClaimRepository::get_by_agent(&pool, &viewer, AgentId::from_uuid(agent))
        .await
        .expect("get_by_agent");
    bad.extend(mismatches(
        "get_by_agent",
        &find("get_by_agent", &got, id),
        &row,
    ));

    let got = ClaimRepository::list(&pool, &viewer, 1000, 0, None)
        .await
        .expect("list");
    bad.extend(mismatches("list", &find("list", &got, id), &row));

    // `list`'s ILIKE shape: the pattern takes $3, so the group bind moves to
    // $4. The public viewer has no group bind; the member viewer below does.
    let got = ClaimRepository::list(&pool, &viewer, 1000, 0, Some("projection reader target"))
        .await
        .expect("list (search)");
    bad.extend(mismatches(
        "list (search, public viewer)",
        &find("list (search, public viewer)", &got, id),
        &row,
    ));

    // A group-private row, read by a member through the search shape: the
    // row is only visible if the group array lands on $4, and a slip onto $3
    // binds a uuid[] where the pattern belongs.
    let (member, group) = fixture::seed_agent_with_group(&pool, "row-projection-member").await;
    let gid =
        fixture::seed_group_claim(&pool, member, group, "the projection group search claim").await;
    diverge(&pool, gid, member, None, 0x5e).await;
    let group_row = stored(&pool, gid).await;
    let outsider = ClaimRepository::list(&pool, &viewer, 1000, 0, Some("projection group search"))
        .await
        .expect("list (search, outsider)");
    assert!(
        outsider.iter().all(|c| c.id.as_uuid() != gid),
        "calibration: the group row is invisible to the public viewer"
    );
    let member_viewer = Viewer::resolve(&pool, member)
        .await
        .expect("resolve the member");
    assert!(
        member_viewer.group_bind().is_some(),
        "calibration: the member viewer binds a group array"
    );
    let got = ClaimRepository::list(
        &pool,
        &member_viewer,
        1000,
        0,
        Some("projection group search"),
    )
    .await
    .expect("list (search, member)");
    bad.extend(mismatches(
        "list (search, member viewer)",
        &find("list (search, member viewer)", &got, gid),
        &group_row,
    ));

    let ids = [id];
    let filter = ClaimListFilter {
        ids: Some(&ids),
        ..ClaimListFilter::default()
    };
    let got = ClaimRepository::list_filtered(&pool, &viewer, &filter, 10, 0)
        .await
        .expect("list_filtered");
    bad.extend(mismatches(
        "list_filtered",
        &find("list_filtered", &got, id),
        &row,
    ));

    let got = ClaimRepository::list_by_belief_range(
        &pool,
        &viewer,
        0.0,
        1.0,
        None,
        1000,
        0,
        false,
        CreatedWindow::ANY,
    )
    .await
    .expect("list_by_belief_range");
    let got: Vec<Claim> = got.into_iter().map(|(c, _)| c).collect();
    bad.extend(mismatches(
        "list_by_belief_range",
        &find("list_by_belief_range", &got, id),
        &row,
    ));

    let got = ClaimRepository::list_by_labels(
        &pool,
        &viewer,
        LabelQuery {
            labels: &label,
            ..LabelQuery::default()
        },
    )
    .await
    .expect("list_by_labels");
    let got: Vec<Claim> = got.into_iter().map(|(c, _)| c).collect();
    bad.extend(mismatches(
        "list_by_labels",
        &find("list_by_labels", &got, id),
        &row,
    ));

    let got = ClaimRepository::list_undecomposed(&pool, &viewer, 1000, 0)
        .await
        .expect("list_undecomposed");
    bad.extend(mismatches(
        "list_undecomposed",
        &find("list_undecomposed", &got, id),
        &row,
    ));

    let got = ClaimRepository::search_by_label_and_text(&pool, &viewer, &label, "reader", 0.0, 10)
        .await
        .expect("search_by_label_and_text");
    bad.extend(mismatches(
        "search_by_label_and_text",
        &find("search_by_label_and_text", &got, id),
        &row,
    ));

    let mut conn = pool.acquire().await.expect("acquire");
    let got = ClaimRepository::find_by_content_hash_and_agent(&mut conn, &viewer, &hash, agent)
        .await
        .expect("find_by_content_hash_and_agent")
        .expect("calibration: the stored digest finds the row");
    drop(conn);
    bad.extend(mismatches("find_by_content_hash_and_agent", &got, &row));

    assert!(
        bad.is_empty(),
        "readers returned fields they did not read:\n{}",
        bad.join("\n")
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_update_returns_carry_the_stored_columns(pool: PgPool) {
    let (_, id, _) = seed_divergent_row(&pool).await;

    let updated = ClaimRepository::update_truth_value(
        &pool,
        ClaimId::from_uuid(id),
        TruthValue::new(0.6).expect("truth"),
    )
    .await
    .expect("update_truth_value");
    assert_is_the_row("update_truth_value", &updated, &stored(&pool, id).await);

    let trace = fixture::seed_reasoning_trace(&pool, id, "deductive").await;
    let updated =
        ClaimRepository::update_trace_id(&pool, ClaimId::from_uuid(id), TraceId::from_uuid(trace))
            .await
            .expect("update_trace_id");
    assert_is_the_row("update_trace_id", &updated, &stored(&pool, id).await);
}

// ---------------------------------------------------------------------------
// The projection is the only way a statement may feed a `ClaimRow`.
// ---------------------------------------------------------------------------

/// The claim repository, by its registered path (a split into `repos/claim/`
/// is followed by `source_files`).
const CLAIM_MODULE: &str = "crates/epigraph-db/src/repos/claim.rs";

/// The macro every `ClaimRow`-decoding statement must project through.
const PROJECTION: &str = "claim_row_columns!(";

/// The seven-column spellings `claim_from_row`'s callers used, after
/// [`normalise`]. Found next to a `ClaimRow` decode, they are a statement that
/// bypasses the projection even when a macro call sits nearby.
const OLD_SPELLINGS: &[&str] = &[
    "SELECT id, content, truth_value",
    "RETURNING id, content, truth_value",
];

fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// `src` with every `//` comment line blanked (newline kept, so line numbers
/// survive): a decode spelled in a doc comment is not a site.
fn strip_comment_lines(src: &str) -> String {
    src.lines()
        .map(|l| {
            if l.trim_start().starts_with("//") {
                ""
            } else {
                l
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Whitespace collapsed and the `c.` / `claims.` qualifiers dropped, so the
/// old spellings match however a statement was wrapped or aliased.
fn normalise(sql: &str) -> String {
    sql.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace("claims.", "")
        .replace("c.", "")
}

/// Byte offsets where a `fn` item starts.
fn fn_starts(code: &str) -> Vec<usize> {
    code.match_indices("fn ")
        .map(|(i, _)| i)
        .filter(|&i| i == 0 || !is_ident(code.as_bytes()[i - 1]))
        .collect()
}

/// The `(`…`)` argument list that opens at `open`, parentheses balanced.
fn call_args(code: &str, open: usize) -> (usize, usize) {
    let mut depth = 0usize;
    for (off, ch) in code[open..].char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return (open, open + off + 1);
                }
            }
            _ => {}
        }
    }
    (open, code.len())
}

/// Every `query_as::<_, T>` in `src` whose `T` decodes a `ClaimRow`, and the
/// ones among them whose statement does not project through
/// [`PROJECTION`], as `(sites found, "line N: why" findings)`.
///
/// `T` is `ClaimRow`, `ClaimRowWithLabels`, or a struct that
/// `#[sqlx(flatten)]`s a `ClaimRow` field; such a local wrapper (`struct Row`)
/// counts only inside the `fn` that defines it, so an unrelated `Row`
/// elsewhere is not a site. A site's statement is its own argument list (the
/// `concat!(…)` shape) or the text between the later of its `fn`'s start and
/// the previous site's call, and the site (the `let sql = …; query_as(&sql)`
/// shape). Both are searched for the macro and for an [`OLD_SPELLINGS`] list.
fn unprojected_claim_row_sites(src: &str) -> (usize, Vec<String>) {
    let code = strip_comment_lines(src);
    let starts = fn_starts(&code);
    let fn_of = |pos: usize| -> (usize, usize) {
        let s = starts
            .iter()
            .rev()
            .find(|&&i| i <= pos)
            .copied()
            .unwrap_or(0);
        let e = starts
            .iter()
            .find(|&&i| i > pos)
            .copied()
            .unwrap_or(code.len());
        (s, e)
    };

    let mut sites: Vec<(usize, usize)> = Vec::new(); // (token start, `(` offset)
    let push_all = |needle: &str, lo: usize, hi: usize, sites: &mut Vec<(usize, usize)>| {
        for (i, _) in code[lo..hi].match_indices(needle) {
            sites.push((lo + i, lo + i + needle.len()));
        }
    };
    for t in ["ClaimRow", "ClaimRowWithLabels"] {
        push_all(&format!("query_as::<_, {t}>"), 0, code.len(), &mut sites);
    }
    for (at, _) in code.match_indices("#[sqlx(flatten)]") {
        let Some(st) = code[..at].rfind("struct ") else {
            continue;
        };
        let name: String = code[st + "struct ".len()..]
            .bytes()
            .take_while(|&b| is_ident(b))
            .map(char::from)
            .collect();
        let field_end = code[at..].find([',', '}']).map_or(code.len(), |e| at + e);
        let flattens_claim_row = code[at..field_end].trim_end().ends_with(": ClaimRow");
        if !flattens_claim_row || name == "ClaimRowWithLabels" {
            continue;
        }
        let (lo, hi) = fn_of(st);
        push_all(&format!("query_as::<_, {name}>"), lo, hi, &mut sites);
    }
    sites.sort_unstable();
    sites.dedup();

    let mut findings = Vec::new();
    let mut prev_end = 0usize;
    for &(tok, after) in &sites {
        let line = code[..tok].matches('\n').count() + 1;
        let own = if code[after..].starts_with('(') {
            call_args(&code, after)
        } else {
            (after, after)
        };
        let lead_from = prev_end.max(fn_of(tok).0);
        let statement = [&code[lead_from..tok], &code[own.0..own.1]].concat();
        prev_end = own.1;
        if !statement.contains(PROJECTION) {
            findings.push(format!(
                "line {line}: decodes a ClaimRow from a statement that does not \
                 project `{PROJECTION}…)`"
            ));
        }
        let flat = normalise(&statement);
        for old in OLD_SPELLINGS {
            if flat.contains(old) {
                findings.push(format!(
                    "line {line}: decodes a ClaimRow from a hand-written `{old}…` list"
                ));
            }
        }
    }
    (sites.len(), findings)
}

/// Every statement that hands a `ClaimRow` its columns projects them through
/// `claim_row_columns!` (review of backlog `cb9f050b`).
///
/// `FromRow` resolves columns by name at RUNTIME, so a new reader that
/// selects the old seven body columns into a `ClaimRow` compiles and passes
/// clippy, then fails every call with a missing-column error (an HTTP 500 or
/// an MCP internal error). The behavioural tests above cover the readers that
/// exist; this pins the ones that do not yet.
#[test]
fn every_claim_row_statement_projects_through_the_macro() {
    let mut sites = 0;
    let mut findings = Vec::new();
    for (path, text) in source_files::module_files(CLAIM_MODULE) {
        let (n, f) = unprojected_claim_row_sites(&text);
        sites += n;
        findings.extend(f.into_iter().map(|f| format!("{path} {f}")));
    }
    assert!(
        findings.is_empty(),
        "every `query_as` into a ClaimRow must project `claim_row_columns!`:\n{}",
        findings.join("\n")
    );
    // 16 direct `ClaimRow` / `ClaimRowWithLabels` decodes plus the flattening
    // wrapper in `list_by_belief_range` when this was written. A lower count
    // means the scanner went blind (a renamed type or a changed call shape),
    // not that the code got safer; lower the floor only with a reason.
    assert!(
        sites >= 17,
        "the scanner found {sites} ClaimRow decode sites, fewer than the 17 it \
         was written against"
    );
}

/// The scanner reports the reviewer's failure shape and passes the shapes the
/// repository uses: the mutation proof for the lint above.
#[test]
fn the_projection_scanner_catches_a_bypassing_statement() {
    let hand_written = r#"
    pub async fn later_reader(e: E) {
        let sql = "SELECT id, content, truth_value, agent_id, trace_id, created_at, updated_at FROM claims";
        sqlx::query_as::<_, ClaimRow>(&sql).fetch_all(e).await
    }
"#;
    let (n, f) = unprojected_claim_row_sites(hand_written);
    assert_eq!((n, f.len()), (1, 2), "hand-written list: {f:?}");

    let inline = r#"
    pub async fn reader(e: E) {
        sqlx::query_as::<_, ClaimRow>(concat!(
            "SELECT ", claim_row_columns!("claims"), " FROM claims WHERE id = $1"
        ))
        .fetch_one(e)
        .await
    }
    pub async fn spliced(e: E) {
        let sql = viewer.splice(concat!("SELECT ", claim_row_columns!("c"), " FROM claims c"), 2);
        sqlx::query_as::<_, ClaimRowWithLabels>(&sql).fetch_all(e).await
    }
"#;
    assert_eq!(unprojected_claim_row_sites(inline), (2, vec![]));

    let second_bypasses = r#"
    pub async fn two(e: E) {
        let a = concat!("SELECT ", claim_row_columns!("c"), " FROM claims c");
        let x = sqlx::query_as::<_, ClaimRow>(&a).fetch_one(e).await;
        let b = "UPDATE claims SET x = 1 RETURNING claims.id, claims.content, claims.truth_value";
        sqlx::query_as::<_, ClaimRow>(&b).fetch_one(e).await
    }
"#;
    let (n, f) = unprojected_claim_row_sites(second_bypasses);
    assert_eq!(n, 2);
    assert_eq!(f.len(), 2, "only the second statement bypasses: {f:?}");
    assert!(f.iter().all(|f| f.starts_with("line 6:")), "{f:?}");

    let wrapper = r#"
    pub async fn ranked(e: E) {
        #[derive(sqlx::FromRow)]
        struct Row {
            #[sqlx(flatten)]
            row: ClaimRow,
            score: f64,
        }
        let sql = "SELECT id, content, truth_value FROM claims";
        sqlx::query_as::<_, Row>(&sql).fetch_all(e).await
    }
    pub async fn unrelated(e: E) {
        struct Row { x: i32 }
        sqlx::query_as::<_, Row>("SELECT 1 AS x").fetch_all(e).await
    }
"#;
    let (n, f) = unprojected_claim_row_sites(wrapper);
    assert_eq!(n, 1, "only the flattening wrapper's decode is a site");
    assert_eq!(f.len(), 2, "{f:?}");

    let doc_only = "/// sqlx::query_as::<_, ClaimRow>(\"SELECT id\")\nfn f() {}\n";
    assert_eq!(unprojected_claim_row_sites(doc_only), (0, vec![]));
}
