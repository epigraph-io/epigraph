//! `strip-evidence-passages`: replace the verbatim source passage an old
//! literature evidence row stores with the citation, locator and BLAKE3 hash a
//! licence-gated ingest writes today, and re-sign the row; and
//! `verify-evidence-strip`, its read-only check (backlog a27d2afa).
//!
//! # What is stripped
//!
//! An `evidence` row of type `reference` with `properties.type =
//! 'literature'`, in one of the two shapes written before the licence gate:
//!
//! * MARKER (the document ingest): `Source: <title> (DOI: <doi>). Passage:
//!   '<passage>'`, target `level_<n>`;
//! * BARE (the `ingest_literature` CLI): the passage alone, target `Page <n>`
//!   or `Full document`. Nothing in such a body says who wrote it: any client
//!   may have stored its own note under that target. So a bare row is stripped
//!   only when its signer is one `--bare-signer` names. The census lists bare
//!   rows by signer with sample ids to choose from.
//!
//! A MARKER row's signer must be named too, with `--marker-signer`: with none
//! named, no marker row is stripped. Which keys anyone can compute is only
//! partly recognised, so it is the operator who says whose rows go. Naming adds
//! nothing to the proof below: a named signer's unproven row is held.
//!
//! Any client could have written either shape, and a `signer_id` alone is a
//! claim, not a proof. So a row of either is HELD unless its old signature
//! verifies under a key of its signer that the claim and edge verifiers admit
//! for the row's date ([`admitted_signature_keys`]): not a revoked or pending
//! key, nor one outside its window. And a key recognised as computable proves
//! nothing, whatever row carries it: an agent's `seed-derived` or placeholder
//! key, one an agent's recorded name, ORCID or model and prompt hash gives, or a
//! former built-in default, whatever its `key_kind` says (`Holder::gives`).
//! That recognition is partial.
//!
//! Both only when no paper row under the row's DOI (every stored spelling,
//! every scope) has a licence that permits retention
//! (`passage_retention_permitted`), which is migration 349's rule. When NO
//! paper row has the DOI (a re-keyed paper), a paper asserting the claim
//! (now, or in a retracted `asserts` edge) keeps the row if its licence
//! permits; with none of those the licence is unknown. When the DOI has paper
//! rows but none records a licence, a paper asserting the claim whose licence
//! permits holds the row: the passage may be that paper's. A licence recorded
//! under the DOI answers for its own text, whatever another paper permits.
//!
//! A DOI is case-insensitive and the stored key keeps its writer's case, so
//! rows are also looked up by the document's folded identity
//! ([`document_identity_key`]). The guard does not do that, so such a row never
//! answers for the DOI: one that may permit HOLDS the evidence row, for its own
//! DOI and for the DOI of a paper asserting its claim.
//!
//! A PLACEHOLDER DOI (`unknown`, `n/a`: [`is_placeholder_document_key`]) names
//! no document, so the paper row under it answers for none of the works merged
//! there. Such a row is stripped only when the papers asserting its claim
//! settle it: at least one, each under its own key, each with a RECORDED
//! licence, none permitting. Anything less is counted and left alone.
//!
//! A licence is free text, and the guard reads every spelling it does not know
//! as "not permitted". Here only a text KNOWN to refuse is a recorded refusal
//! ([`super::licence_text`]): a word such as `unknown` records nothing, and
//! any other text (an open licence in another spelling, a sentence) holds the
//! row until somebody normalises it. The census prints every distinct text,
//! how it was read and for how many rows.
//!
//! For each reason a row is held the census prints the rows, the distinct
//! signers they name and how many of each signer's keys are computable, that
//! is, not its holder's alone ([`Keys`]). It only counts: no option takes a
//! row held for want of a proof. The same is printed for the signers of the rows
//! to strip, and for every proven row whether an enrolled key proved it or only
//! the agent's own ([`Rows`]). It also prints how many prompt snapshots it read
//! for those signers: a role that may read the table but is shown none of its
//! rows gets no error, only a count that is too low.
//!
//! The strip cannot be undone from the graph, so the match is exact and
//! everything else is counted and left alone: a sealed row, a row whose
//! `content_hash` is not the BLAKE3 of its body, a marker row that does not
//! parse back to itself, another writer's literature shape, a body that keeps
//! a passage beside its hash. Figure rows are counted, never touched. So are
//! claims: a paragraph (level 2) claim's own content is not evidence.
//!
//! A row left alone while no licence is shown to permit its text is listed
//! apart, with sample ids, and `verify-evidence-strip` exits 4 while there is
//! one: the run is done, the passages are not all gone. A row that is to keep
//! its text (a client's own note) is accepted by naming it, the hash of the
//! text that was read and a reason in a file (`--accept-held`,
//! [`parse_accepted`]). Another text under that id is not accepted. The
//! verification prints each such row with its hash, and 0 needs every one
//! accounted for.
//!
//! A paper with NO recorded licence reads as closed, as the database's guard
//! reads it, when its key is a DOI. A key that is not one (a minted `urn:`, a
//! page's URL) may be someone's own document, so its row is held until a
//! licence is recorded on its paper row. The census splits the rows by what
//! answered ([`Basis`]), with the papers, keys and sample ids of each, and
//! lists every key that is not a DOI.
//!
//! # What is written
//!
//! [`withheld_passage_body`], the ingest's own formatter, with a locator that
//! ends in `source_verifiable: false`: these rows never recorded a byte span.
//! A BARE row stored no title; it takes one only from a paper row every reader
//! of the evidence can read, else [`NO_TITLE`]. The licence named is taken by
//! the same rule. In one statement: body, `content_hash`, `signature` over it,
//! `signer_id`, and both embedding columns set to NULL (a stored vector was
//! derived from the removed text; `reembed` derives a new one). In the same
//! transaction the row's `evidence_embeddings` (migration 449) are deleted, for
//! the same reason. Id, claim, edges, tenancy and `created_at` stay.
//!
//! `signer_id` becomes the server's: a row whose signer was another agent
//! (the CLI's) reads as the server's from then on. The manifest keeps the
//! replaced signer and signature, and the census counts rows by signer.
//!
//! The new signature vouches for the body this verb wrote, not for the old
//! one; that the old one was proven is why the row could be stripped.
//!
//! # Run shape
//!
//! Maintenance DSN only. The dry run is READ-ONLY. `--apply` needs
//! `--expect-count` (the dry run's `to_strip`), `--manifest-out` (a new file),
//! `--reason`, `--signing-key-file` (64 hex characters, in a file only its
//! owner can read; never an argument, never printed) and `--signer`, the agent
//! that key signs for: refused unless the database admits that key for that
//! agent now. Nothing is ever registered. Batches run in evidence-id order,
//! each in its own transaction; its lines are `fsync`ed to the manifest BEFORE
//! its COMMIT and a `committed_batch` line follows it. `--max-batches` stops
//! early, and a re-run (new count, new manifest) takes the rest. The dry run
//! prints the ids of every batch an apply with its `--batch-size` and
//! `--max-batches` takes ([`Census::batches`]). A run holds
//! the advisory lock [`LOCK_NAME`]. One `security_events` row per run.
//!
//! `--confirm-strip` takes the digest the dry run printed over the signers it
//! named, of either shape, the ids those batches take, and every row to strip:
//! its id, the body it holds, the body it would get, its basis, the
//! signature that proved its signer, and the id, key and licence of each paper
//! row read for it (`Strip::fingerprint`). The papers asserting its claim are
//! read, and so covered, unless a licence recorded under its DOI answers: then
//! they do not bear on it. `--apply` takes its own census and refuses unless
//! the count and the digest are the dry run's; then each batch strips only rows
//! for which all of it still holds. A row that becomes strippable or rests on
//! something else meanwhile is counted and left for the next run. So is, under
//! a count of its own, a row the census took unchanged for a later batch than
//! this run's last, when rows gone before it bring it into a page. In the
//! other direction, each batch locks its rows, then the paper rows whose
//! licence it relies on, and only then reads the licences it acts on: one
//! recorded before that is honoured, and one being recorded is waited for.
//!
//! PAUSE INGEST AND LICENCE WORK for the apply. An `asserts` edge or a paper
//! row still being written holds no lock a batch could wait on, and a table
//! lock would deadlock with the acts that take evidence rows before papers and
//! edges, as a batch does. So a batch that has its row locks looks for another
//! session with an open write on `papers` or `edges` and, on finding one,
//! rolls back and stops the run (exit 2). It looks again when its rows are
//! written, just before its manifest lines and its COMMIT, and then reads the
//! papers, edges and keys and judges its rows a second time: a paper or an
//! edge committed since stops the run the same way (`recheck`).
//!
//! What stays open is the time from the start of that second reading of the
//! papers to the end of the COMMIT: the reading itself, the edges and keys
//! read after it, the judging of every row of the batch (each signature
//! verified), the manifest's `fsync` and the commit. It grows with the batch
//! and with the number of papers. A licensed paper committed in it does not
//! save the passage, nor does an `asserts` edge committed after the edges were
//! read. Only pausing ingest and licence work covers that time.
//!
//! The manifest holds ids, hashes and signatures only, never a title or a
//! passage.
//!
//! # There is no reverse verb
//!
//! The passage is gone from the graph, and a re-ingest does NOT restore it on
//! a claim that already exists: it writes evidence for the claims it CREATES,
//! not for one it converges onto. Only a backup holds a stripped row's text;
//! the manifest's hashes identify the exact passage and body each row held.

use super::licence_text::{self, Reading};
use anyhow::{anyhow, bail, Context};
use chrono::{DateTime, Utc};
use ed25519_dalek::VerifyingKey;
use epigraph_crypto::{
    keypair_from_llm_agent_prehashed, AgentSigner, ContentHasher, SignatureScheme,
    SignatureVerifier, SignedEntity,
};
use epigraph_db::repos::agent::KEY_KIND_SEED_DERIVED;
use epigraph_db::repos::agent_key::{admitted_signature_keys, KeyAdmissionEnd, KeyLifecycle};
use epigraph_db::repos::agent_lookup::derived_key_evidence;
use epigraph_db::repos::paper::{
    canonical_document_key, document_identity_key, is_bare_doi, is_placeholder_document_key,
};
use epigraph_db::repos::system_agent::SystemAgentRole;
use epigraph_db::AgentKeyRepository;
use epigraph_ingest::common::licence::withheld_passage_body;
use epigraph_ingest::document::builder::NOT_SOURCE_VERIFIABLE;
use regex::Regex;
use serde_json::{json, Value};
use sqlx::{Connection, PgConnection, PgPool};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use uuid::Uuid;

/// The name the default signer of `ingest-document` was derived from before
/// backlog bfc2eff8 removed it (`keypair_from_name`).
pub const LEGACY_DEFAULT_SIGNER_NAME: &str = "document-ingest-cli";

/// The manifest's `manifest` key.
pub const OPERATION: &str = "strip-evidence-passages";
/// The manifest format version this build writes and reads.
pub const VERSION: i64 = 1;
/// `security_events.event_type` of an applied run.
pub const EVENT_APPLY: &str = "evidence.passage_strip";
/// The session advisory lock an applied run holds throughout.
pub const LOCK_NAME: &str = "epigraph-operator:strip-evidence-passages";
/// The largest batch a run takes.
pub const MAX_BATCH: usize = 5_000;
/// The title a BARE row's new body names when no paper row its readers can
/// read has one.
pub const NO_TITLE: &str = "title not recorded";

const PASSAGE_OPEN: &str = "Passage: '";
const KEY_FILE_MAX_BYTES: u64 = 1024;

/// The signers whose rows a run may strip, by the shape of the row. Naming one
/// proves nothing about its rows ([`Proof`]).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Named {
    /// Those whose BARE rows are the CLI's passages, not a note.
    pub bare: BTreeSet<Uuid>,
    /// Those whose MARKER rows may go.
    pub marker: BTreeSet<Uuid>,
}

impl Named {
    /// The flags that name them again.
    fn flags(&self) -> String {
        let bare = self.bare.iter().map(|a| format!(" --bare-signer {a}"));
        let marker = self.marker.iter().map(|a| format!(" --marker-signer {a}"));
        bare.chain(marker).collect()
    }
}

/// The run's options.
#[derive(Debug, Clone)]
pub struct Options {
    pub apply: bool,
    pub expect_count: Option<u64>,
    /// The dry run's [`Census::digest`].
    pub confirm_strip: Option<String>,
    pub manifest_out: Option<PathBuf>,
    pub reason: String,
    pub signing_key_file: Option<PathBuf>,
    pub signer: Option<Uuid>,
    pub named: Named,
    pub batch_size: usize,
    pub max_batches: Option<usize>,
    pub lock_timeout: String,
    pub statement_timeout: String,
}

/// Refuse a bad option set before any connection.
///
/// # Errors
/// `--batch-size` out of range; under `--apply`, any of its required options
/// missing, or a manifest path that exists.
pub fn validate(o: &Options) -> anyhow::Result<()> {
    if o.batch_size == 0 || o.batch_size > MAX_BATCH {
        bail!("--batch-size must be 1..={MAX_BATCH}");
    }
    if o.apply {
        if o.expect_count.is_none() {
            bail!("--apply needs --expect-count <the dry run's to_strip>");
        }
        if o.confirm_strip.is_none() {
            bail!("--apply needs --confirm-strip <the digest the dry run prints>");
        }
        let Some(path) = &o.manifest_out else {
            bail!("--apply needs --manifest-out <a new file>");
        };
        if path.exists() {
            bail!(
                "--manifest-out {} exists; a manifest is never overwritten",
                path.display()
            );
        }
        if o.reason.trim().is_empty() {
            bail!("--apply needs --reason <text>");
        }
        if o.signing_key_file.is_none() {
            bail!("--apply needs --signing-key-file <the server signer's key file>");
        }
        if o.signer.is_none() {
            bail!("--apply needs --signer <the agent that key signs for>");
        }
    }
    Ok(())
}

/// Read an Ed25519 private key file. No error carries its content.
///
/// # Errors
/// Not a regular file (a symlink included), another user's, open to group or
/// others, or not 64 hex characters.
pub fn read_key_file(path: &Path) -> anyhow::Result<AgentSigner> {
    use std::os::unix::fs::MetadataExt;
    let shown = path.display();
    let named = std::fs::symlink_metadata(path).with_context(|| format!("signing key {shown}"))?;
    if !named.file_type().is_file() {
        bail!("signing key {shown} is not a regular file (a symlink is never followed)");
    }
    let file = File::open(path).with_context(|| format!("signing key {shown}"))?;
    let meta = file.metadata()?;
    if (meta.dev(), meta.ino()) != (named.dev(), named.ino()) {
        bail!("signing key {shown} was replaced while it was being opened");
    }
    if meta.uid() != rustix::process::geteuid().as_raw() {
        bail!("signing key {shown} is not owned by this process's user");
    }
    if meta.mode() & 0o077 != 0 {
        bail!("signing key {shown} is open to group or others (want mode 0600 or 0400)");
    }
    let mut text = String::new();
    file.take(KEY_FILE_MAX_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|_| anyhow!("signing key {shown} is not readable text"))?;
    let decoded = hex::decode(text.trim())
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok());
    let Some(mut secret) = decoded else {
        bail!("signing key {shown} is not 64 hex characters");
    };
    let signer = AgentSigner::from_bytes(&secret)
        .map_err(|_| anyhow!("signing key {shown} is not a usable Ed25519 key"));
    secret.fill(0);
    signer
}

/// Refuse a key the database does not admit for `signer` now.
async fn require_admitted(pool: &PgPool, signer: Uuid, key: &[u8; 32]) -> anyhow::Result<()> {
    let admission = AgentKeyRepository::signer_key_admission(pool, signer, key).await?;
    if admission.end == KeyAdmissionEnd::NotAdmitted {
        bail!(
            "refusing: the signing key (public half {}) is not one the database admits for \
             agent {signer} now; name the agent this key signs for. Nothing was written",
            hex::encode(key)
        );
    }
    Ok(())
}

/// What an old body is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shape<'a> {
    /// Already the citation, locator and hash.
    Withheld,
    /// The document ingest's old body.
    Marker { title: &'a str, passage: &'a str },
    /// The CLI's old body: the passage alone.
    Bare { passage: &'a str },
    /// Neither; the label it is counted under.
    Other(&'static str),
}

/// Migration 349's pattern for a body that holds no passage, character for
/// character (`epigraph_evidence_passage_licence_guard`; its `.` matches a
/// newline and its anchors are the whole body's, hence `(?s)` in
/// [`is_withheld`]).
pub const WITHHELD_PATTERN: &str = r"^Source: .* \(DOI: .*\)\. Locator: .*\. Passage BLAKE3: [0-9a-f]{64}\. Passage not retained \((licence unknown|licence: .+)\)\.$";

/// Whether migration 349's guard reads `body` as holding no passage.
///
/// # Panics
/// Never: the pattern is a constant a test compiles.
#[must_use]
pub fn is_withheld(body: &str) -> bool {
    static RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(&format!("(?s){WITHHELD_PATTERN}")).expect("a valid pattern"));
    RE.is_match(body) && !body.contains(PASSAGE_OPEN)
}

/// `Page <n>` / `Full document`, the CLI's two targets, in the wording its
/// locators use now.
fn cli_locator(target: &str) -> Option<String> {
    if target == "Full document" {
        return Some("full document".to_string());
    }
    let n = target.strip_prefix("Page ")?;
    (!n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())).then(|| format!("page {n}"))
}

fn is_level(target: &str) -> bool {
    target
        .strip_prefix("level_")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Classify a literature body by its writer's exact shape.
#[must_use]
pub fn classify<'a>(body: &'a str, doi: &str, target: &str) -> Shape<'a> {
    if is_withheld(body) {
        return Shape::Withheld;
    }
    if is_level(target) {
        let parsed = body.strip_prefix("Source: ").and_then(|rest| {
            let (title, tail) = rest.split_once(&format!(" (DOI: {doi}). {PASSAGE_OPEN}"))?;
            Some((title, tail.strip_suffix('\'')?))
        });
        return match parsed {
            Some((title, _)) if title.contains(". Passage BLAKE3: ") => {
                Shape::Other("keeps a passage beside its hash")
            }
            Some((title, passage)) => Shape::Marker { title, passage },
            None if body.contains(". Passage BLAKE3: ") => {
                Shape::Other("keeps a passage beside its hash")
            }
            None => Shape::Other("a level_<n> row that does not parse as a marker body"),
        };
    }
    if cli_locator(target).is_none() {
        return Shape::Other("another writer's extraction target");
    }
    if body.trim().is_empty() {
        return Shape::Other("an empty body");
    }
    if body.starts_with("Source: ") {
        return Shape::Other("a Page/Full document row whose body is a citation");
    }
    Shape::Bare { passage: body }
}

#[derive(Debug, Clone)]
struct Paper {
    id: Uuid,
    /// Its key, as stored.
    doi: String,
    title: Option<String>,
    licence: Option<String>,
    reading: Reading,
    visibility: String,
    owner: Uuid,
}

impl Paper {
    fn new(
        id: Uuid,
        doi: String,
        title: Option<String>,
        licence: Option<String>,
        visibility: String,
        owner: Uuid,
    ) -> Self {
        let filled = |s: Option<String>| s.filter(|s| !s.trim().is_empty());
        Self {
            id,
            doi,
            reading: licence_text::read(licence.as_deref()),
            title: filled(title),
            licence: filled(licence),
            visibility,
            owner,
        }
    }

    fn permits(&self) -> bool {
        self.reading == Reading::Permits
    }

    /// The licence that refuses, as recorded.
    fn refusal(&self) -> Option<&str> {
        self.licence
            .as_deref()
            .filter(|_| self.reading == Reading::Refuses)
    }

    /// Whether every reader of a row in this tenancy may read the paper row.
    fn readable_by_readers_of(&self, row: &EvidenceRow) -> bool {
        readable(&self.visibility, self.owner, row)
    }
}

/// Whether every reader of `row` may read something in this tenancy.
fn readable(visibility: &str, owner: Uuid, row: &EvidenceRow) -> bool {
    visibility == "public" || (row.visibility == "group" && owner == row.owner_group_id)
}

/// Every paper row by canonical document key, so a DOI finds its rows under
/// any stored spelling, and the keys that name one document.
#[derive(Default)]
struct Papers {
    by_key: HashMap<String, Vec<Paper>>,
    /// The canonical keys of each document, by its case-folded identity.
    spellings: HashMap<String, BTreeSet<String>>,
}

impl Papers {
    fn add(&mut self, paper: Paper) {
        let key = canonical_document_key(&paper.doi);
        if let Some(document) = document_identity_key(&key) {
            self.spellings
                .entry(document)
                .or_default()
                .insert(key.clone());
        }
        self.by_key.entry(key).or_default().push(paper);
    }

    /// The rows under `doi`, as migration 349's guard finds them.
    fn under(&self, doi: &str) -> &[Paper] {
        self.by_key
            .get(&canonical_document_key(doi))
            .map_or(&[], Vec::as_slice)
    }

    /// The rows of the document `doi` names under another key: a DOI is
    /// case-insensitive, and the stored key is not folded.
    fn twins(&self, doi: &str) -> impl Iterator<Item = &Paper> {
        let key = canonical_document_key(doi);
        document_identity_key(&key)
            .and_then(|document| self.spellings.get(&document))
            .into_iter()
            .flatten()
            .filter(move |other| **other != key)
            .filter_map(|other| self.by_key.get(other))
            .flatten()
    }
}

async fn read_papers(conn: &mut PgConnection) -> anyhow::Result<Papers> {
    type Row = (String, Uuid, Option<String>, Option<String>, String, Uuid);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT doi, id, title, licence, visibility::text, owner_group_id FROM public.papers \
          ORDER BY id",
    )
    .fetch_all(&mut *conn)
    .await?;
    let mut out = Papers::default();
    for (doi, id, title, licence, visibility, owner) in rows {
        out.add(Paper::new(id, doi, title, licence, visibility, owner));
    }
    Ok(out)
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct EvidenceRow {
    id: Uuid,
    claim_id: Uuid,
    evidence_type: String,
    raw_content: Option<String>,
    content_hash: Vec<u8>,
    signature: Option<Vec<u8>>,
    signer_id: Option<Uuid>,
    created_at: DateTime<Utc>,
    visibility: String,
    owner_group_id: Uuid,
    doi: Option<String>,
    target: Option<String>,
    has_vector: bool,
    sealed: bool,
}

impl EvidenceRow {
    /// Whether its DOI is one that names no document.
    fn has_placeholder_doi(&self) -> bool {
        is_placeholder_document_key(self.doi.as_deref().unwrap_or(""))
    }
}

const COLUMNS: &str = "\
    ev.id, ev.claim_id, ev.evidence_type::text AS evidence_type, ev.raw_content, \
    ev.content_hash, ev.signature, ev.signer_id, ev.created_at, ev.visibility::text AS visibility, \
    ev.owner_group_id, ev.properties->>'doi' AS doi, \
    ev.properties->>'extraction_target' AS target, \
    (ev.embedding IS NOT NULL OR ev.embedding_3072 IS NOT NULL \
     OR EXISTS (SELECT 1 FROM public.evidence_embeddings v WHERE v.evidence_id = ev.id)) \
        AS has_vector, \
    (ev.raw_content IS NOT DISTINCT FROM '[sealed]' \
     OR EXISTS (SELECT 1 FROM public.claim_encryption ce WHERE ce.claim_id = ev.claim_id) \
     OR EXISTS (SELECT 1 FROM public.evidence_encryption ee WHERE ee.evidence_id = ev.id)) \
        AS sealed";

/// The next page of literature rows after `after`, in id order.
async fn page(
    conn: &mut PgConnection,
    after: Uuid,
    limit: usize,
) -> anyhow::Result<Vec<EvidenceRow>> {
    Ok(sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM public.evidence ev \
          WHERE ev.id > $1 AND ev.properties->>'type' = 'literature' \
          ORDER BY ev.id LIMIT $2"
    ))
    .bind(after)
    .bind(i64::try_from(limit).unwrap_or(i64::MAX))
    .fetch_all(&mut *conn)
    .await?)
}

/// One row to strip, computed.
#[derive(Debug)]
struct Strip {
    id: Uuid,
    claim: Uuid,
    kind: &'static str,
    old_content_hash: Vec<u8>,
    old_signature: Option<Vec<u8>>,
    old_signer: Option<Uuid>,
    passage_hash: String,
    body: String,
    had_vector: bool,
    untitled: bool,
    /// Every paper row read for this verdict.
    read: Vec<PaperRead>,
    /// The row's canonical document key.
    key: String,
    basis: Basis,
    /// The paper rows [`Self::basis`] is about.
    answered_by: Vec<Uuid>,
    /// Whether the old signature proves the old signer.
    proof: Proof,
}

/// A paper row a verdict was read from.
#[derive(Debug)]
struct PaperRead {
    /// How it bears on the row: under its DOI, asserting its claim, or a twin.
    role: &'static str,
    id: Uuid,
    doi: String,
    licence: Option<String>,
    reading: Reading,
}

impl PaperRead {
    fn new(role: &'static str, p: &Paper) -> Self {
        Self {
            role,
            id: p.id,
            doi: p.doi.clone(),
            licence: p.licence.clone(),
            reading: p.reading,
        }
    }
}

/// What says that no licence permits a row's passage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Basis {
    /// A paper row that answers has a licence known to refuse, and none may
    /// permit.
    /// Under a placeholder DOI those are the papers asserting the claim.
    Recorded,
    /// Its key is a DOI whose paper row has no licence recorded.
    DoiUnrecorded,
    /// Its key is a DOI no paper row has.
    DoiNoPaper,
    /// No licence is recorded, and its key is a `urn:`. Held.
    Urn,
    /// No licence is recorded, and its key is a URL. Held.
    Url,
    /// No licence is recorded, and its key is of no known kind. Held.
    OtherKey,
}

impl Basis {
    const ALL: [Self; 6] = [
        Self::Recorded,
        Self::DoiUnrecorded,
        Self::DoiNoPaper,
        Self::Urn,
        Self::Url,
        Self::OtherKey,
    ];

    /// Of a row whose canonical key is `key` and whom `papers` answer.
    fn of(key: &str, papers: &[&Paper]) -> Self {
        if papers.iter().any(|p| p.refusal().is_some()) {
            Self::Recorded
        } else if is_bare_doi(key) {
            if papers.is_empty() {
                Self::DoiNoPaper
            } else {
                Self::DoiUnrecorded
            }
        } else if key.to_ascii_lowercase().starts_with("urn:") {
            Self::Urn
        } else if key.contains("://") {
            Self::Url
        } else {
            Self::OtherKey
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Recorded => "a recorded licence that does not permit retention",
            Self::DoiUnrecorded => "NO licence recorded: a DOI with a paper row",
            Self::DoiNoPaper => "NO licence recorded: a DOI with no paper row",
            Self::Urn => "NO licence recorded: a urn: key",
            Self::Url => "NO licence recorded: a URL key",
            Self::OtherKey => "NO licence recorded: another kind of key",
        }
    }

    /// Whether a row on this basis is left alone.
    const fn holds(self) -> bool {
        matches!(self, Self::Urn | Self::Url | Self::OtherKey)
    }
}

impl Strip {
    /// The BLAKE3 of everything this verdict rests on: the body held and the
    /// body to be written, the shape, the basis, the signature that proved the
    /// signer and the kind of key it did so under, and each paper row read with
    /// its key and licence.
    fn fingerprint(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        let mut field = |bytes: &[u8]| {
            h.update(&(bytes.len() as u64).to_le_bytes());
            h.update(bytes);
        };
        field(&self.old_content_hash);
        field(&ContentHasher::hash(self.body.as_bytes()));
        field(self.kind.as_bytes());
        field(self.basis.label().as_bytes());
        field(self.signer().as_bytes());
        field(self.old_signature.as_deref().unwrap_or_default());
        field(&[u8::from(self.proof == Proof::Proven { enrolled: true })]);
        for p in &self.read {
            field(p.role.as_bytes());
            field(p.id.as_bytes());
            field(p.doi.as_bytes());
            // No licence and a licence are told apart: a text is never blank.
            field(p.licence.as_deref().unwrap_or_default().as_bytes());
        }
        *h.finalize().as_bytes()
    }

    /// Whether this is what the census held for the row.
    fn is_confirmed(&self, confirmed: &Confirmed) -> bool {
        confirmed.get(&self.id) == Some(&self.fingerprint())
    }

    fn signer(&self) -> String {
        self.old_signer
            .map_or_else(|| "no signer".to_string(), |a| a.to_string())
    }
}

#[derive(Debug)]
enum Verdict {
    Strip(Box<Strip>),
    /// A row of a shape this verb takes, left alone under this census label
    /// and still holding its passage.
    Kept(&'static str, Box<Strip>),
    /// Left alone, under this census label: licensed, or holding no text.
    Leave(&'static str),
    /// Left alone, under this census label, and still holding text no licence
    /// is shown to permit: the row and the BLAKE3 of that text.
    Held(&'static str, Uuid, [u8; 32], Option<Uuid>),
    Withheld,
}

const LEAVE_LICENSED: &str = "licensed: a paper under its DOI permits retention";
const LEAVE_ASSERTER: &str =
    "licensed: its DOI names no paper, and a paper asserting its claim permits retention";
const HELD_UNNAMED: &str =
    "a bare Page/Full document body whose signer --bare-signer does not name";
const HELD_UNNAMED_MARKER: &str = "a proven marker body whose signer --marker-signer does not name";
const HELD_UNSETTLED: &str =
    "placeholder DOI: the papers asserting its claim do not settle its licence";

const HELD_ASSERTER: &str =
    "its DOI has no licence recorded, and a paper asserting its claim may permit retention";
const HELD_UNRECOGNISED: &str =
    "a licence text that is not recognised: it may permit retention until normalised";
const HELD_TWIN: &str =
    "a paper row of the same document under another spelling of its key may permit retention";

/// A paper asserting a row's claim.
#[derive(Debug, Clone)]
struct Asserter {
    paper: Paper,
    /// Whether the paper row's own key names a document.
    keyed: bool,
    edge_visibility: String,
    edge_owner: Uuid,
}

/// The papers asserting each claim, by a current or a retracted edge.
async fn read_asserters(
    conn: &mut PgConnection,
    claims: &[Uuid],
) -> anyhow::Result<HashMap<Uuid, Vec<Asserter>>> {
    type Row = (
        Uuid,
        Uuid,
        String,
        Option<String>,
        Option<String>,
        String,
        Uuid,
        String,
        Uuid,
    );
    let mut out: HashMap<Uuid, Vec<Asserter>> = HashMap::new();
    if claims.is_empty() {
        return Ok(out);
    }
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT e.target_id, p.id, p.doi, p.title, p.licence, p.visibility::text, p.owner_group_id, \
                e.visibility::text, e.owner_group_id \
           FROM public.edges e JOIN public.papers p ON p.id = e.source_id \
          WHERE e.source_type = 'paper' AND e.target_type = 'claim' \
            AND e.relationship = 'asserts' AND e.target_id = ANY($1) \
          ORDER BY e.target_id, p.id, e.id",
    )
    .bind(claims)
    .fetch_all(&mut *conn)
    .await?;
    for (claim, id, doi, title, licence, visibility, owner, edge_visibility, edge_owner) in rows {
        out.entry(claim).or_default().push(Asserter {
            keyed: !is_placeholder_document_key(&doi),
            paper: Paper::new(id, doi, title, licence, visibility, owner),
            edge_visibility,
            edge_owner,
        });
    }
    Ok(out)
}

/// Judge a page of rows.
async fn judge(
    conn: &mut PgConnection,
    papers: &Papers,
    named: &Named,
    rows: Vec<EvidenceRow>,
) -> anyhow::Result<Vec<Verdict>> {
    // Whose licence its DOI does not answer.
    let unanswered: Vec<&EvidenceRow> = rows
        .iter()
        .filter(|r| {
            r.has_placeholder_doi()
                || papers
                    .under(r.doi.as_deref().unwrap_or(""))
                    .iter()
                    .all(|p| p.reading == Reading::Unrecorded)
        })
        .collect();
    let claims: Vec<Uuid> = unanswered.iter().map(|r| r.claim_id).collect();
    let unanswered: HashSet<Uuid> = unanswered.iter().map(|r| r.id).collect();
    let asserters = read_asserters(conn, &claims).await?;
    let signers: BTreeSet<Uuid> = rows.iter().filter_map(|r| r.signer_id).collect();
    let keys = read_keys(conn, &signers).await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let doi = r.doi.clone().unwrap_or_default();
            // Read for this row only when its DOI does not answer.
            let asserting = if unanswered.contains(&r.id) {
                asserters.get(&r.claim_id).map_or(&[][..], Vec::as_slice)
            } else {
                &[]
            };
            let twins: Vec<&Paper> = papers
                .twins(&doi)
                .chain(asserting.iter().flat_map(|a| papers.twins(&a.paper.doi)))
                .collect();
            judge_row(r, papers.under(&doi), &twins, asserting, named, &keys)
        })
        .collect())
}

fn judge_row(
    r: EvidenceRow,
    papers: &[Paper],
    twins: &[&Paper],
    asserting: &[Asserter],
    named: &Named,
    keys: &SignerKeys,
) -> Verdict {
    let Some(body) = r.raw_content.as_deref() else {
        return Verdict::Withheld;
    };
    if body == "[sealed]" {
        return Verdict::Leave("sealed");
    }
    if body.trim().is_empty() {
        return Verdict::Leave("an empty body");
    }
    let text_hash = ContentHasher::hash(body.as_bytes());
    let held = |label| Verdict::Held(label, r.id, text_hash, r.signer_id);
    let doi = r.doi.as_deref().unwrap_or("");
    let target = r.target.as_deref().unwrap_or("");
    let shape = classify(body, doi, target);
    if shape == Shape::Withheld {
        return Verdict::Withheld;
    }
    if papers.iter().any(Paper::permits) {
        return Verdict::Leave(LEAVE_LICENSED);
    }
    let placeholder = r.has_placeholder_doi();
    if (papers.is_empty() || placeholder) && asserting.iter().any(|a| a.paper.permits()) {
        return Verdict::Leave(LEAVE_ASSERTER);
    }
    if r.sealed {
        return held("its claim or itself is sealed, yet its body is text");
    }
    if doi.trim().is_empty() {
        return held("no DOI");
    }
    if r.evidence_type != "reference" {
        return held("not a reference row");
    }
    // What the row's own readers may read of the paper that answered: under a
    // placeholder DOI an asserting one, and only if they may read that it
    // asserts the claim.
    let answered: Vec<&Paper> = if placeholder {
        asserting
            .iter()
            .filter(|a| readable(&a.edge_visibility, a.edge_owner, &r))
            .map(|a| &a.paper)
            .collect()
    } else {
        papers.iter().collect()
    };
    let readable = || answered.iter().filter(|p| p.readable_by_readers_of(&r));
    let (kind, title, passage, locator) = match shape {
        Shape::Marker { title, passage } => ("marker", Some(title), passage, target.to_string()),
        Shape::Bare { passage } => (
            "bare",
            readable().find_map(|p| p.title.as_deref()),
            passage,
            cli_locator(target).unwrap_or_else(|| target.to_string()),
        ),
        Shape::Other(label) => return held(label),
        Shape::Withheld => return Verdict::Withheld,
    };
    if text_hash.as_slice() != r.content_hash.as_slice() {
        return held("content_hash is not its body's BLAKE3");
    }
    let passage_hash = ContentHasher::to_hex(&ContentHasher::hash(passage.as_bytes()));
    let licence = readable().find_map(|p| p.refusal());
    let title = title.filter(|t| !t.trim().is_empty() && !t.contains(PASSAGE_OPEN));
    let new_body = withheld_passage_body(
        title.unwrap_or(NO_TITLE),
        doi,
        &format!("{locator}, {NOT_SOURCE_VERIFIABLE}"),
        &passage_hash,
        licence,
    );
    if !is_withheld(&new_body) {
        return held("its DOI or licence cannot be written in the withheld shape");
    }
    let answering: Vec<&Paper> = if placeholder {
        asserting.iter().map(|a| &a.paper).collect()
    } else {
        papers.iter().collect()
    };
    let key = canonical_document_key(doi);
    let basis = Basis::of(&key, &answering);
    let bare = kind == "bare";
    let of_shape = if bare { &named.bare } else { &named.marker };
    let is_named = r.signer_id.is_some_and(|a| of_shape.contains(&a));
    let strip = Box::new(Strip {
        id: r.id,
        claim: r.claim_id,
        kind,
        passage_hash,
        body: new_body,
        had_vector: r.has_vector,
        untitled: title.is_none(),
        read: papers
            .iter()
            .map(|p| PaperRead::new("doi", p))
            .chain(
                asserting
                    .iter()
                    .map(|a| PaperRead::new("asserts", &a.paper)),
            )
            .chain(twins.iter().map(|p| PaperRead::new("twin", p)))
            .collect(),
        key,
        basis,
        answered_by: answering.iter().map(|p| p.id).collect(),
        proof: Proof::of(&r, keys),
        old_content_hash: r.content_hash,
        old_signature: r.signature,
        old_signer: r.signer_id,
    });
    let answers = asserting.iter().filter(|_| placeholder).map(|a| &a.paper);
    if papers
        .iter()
        .chain(answers)
        .any(|p| p.reading == Reading::Unrecognised)
    {
        Verdict::Kept(HELD_UNRECOGNISED, strip)
    } else if twins.iter().any(|p| p.reading.may_permit()) {
        Verdict::Kept(HELD_TWIN, strip)
    } else if placeholder
        && (asserting.is_empty()
            || asserting
                .iter()
                .any(|a| !a.keyed || a.paper.refusal().is_none()))
    {
        Verdict::Kept(HELD_UNSETTLED, strip)
    } else if !placeholder
        && basis != Basis::Recorded
        && asserting.iter().any(|a| a.paper.reading.may_permit())
    {
        Verdict::Kept(HELD_ASSERTER, strip)
    } else if strip.basis.holds() {
        Verdict::Kept(strip.basis.label(), strip)
    } else if bare && !is_named {
        Verdict::Kept(HELD_UNNAMED, strip)
    } else if let Some(label) = strip.proof.holds() {
        Verdict::Kept(label, strip)
    } else if !is_named {
        // After the proof: these are the rows naming their signer would take.
        Verdict::Kept(HELD_UNNAMED_MARKER, strip)
    } else {
        Verdict::Strip(strip)
    }
}

/// How many ids of a count are printed.
const SAMPLE: usize = 5;

/// A count of rows and the first few of their ids.
#[derive(Debug, Default, Clone)]
pub struct Tally {
    pub n: u64,
    pub sample: Vec<Uuid>,
}

impl Tally {
    fn add(&mut self, id: Uuid) {
        self.n += 1;
        if self.sample.len() < SAMPLE {
            self.sample.push(id);
        }
    }

    fn show(&self) -> String {
        let ids: Vec<String> = self.sample.iter().map(Uuid::to_string).collect();
        format!("{} (e.g. {})", self.n, ids.join(", "))
    }
}

/// The rows a run may strip, each with its [`Strip::fingerprint`].
type Confirmed = BTreeMap<Uuid, [u8; 32]>;

/// The read-only census.
#[derive(Debug, Default, Clone)]
pub struct Census {
    /// The signers it was taken for.
    pub named: Named,
    /// Rows `--apply` strips.
    pub to_strip: u64,
    /// Those rows: an applied run strips no other.
    confirmed: Confirmed,
    /// How many literature rows precede each of them in id order.
    position: BTreeMap<Uuid, usize>,
    pub by_kind: BTreeMap<&'static str, u64>,
    /// The rows of [`Self::to_strip`], and those a [`Basis`] holds, by basis.
    pub by_basis: BTreeMap<Basis, Answered>,
    /// The licence texts read for the rows of a shape this verb takes, as
    /// recorded, with how each was read and the rows it was read for.
    pub licences: BTreeMap<(Reading, String), u64>,
    /// Of [`Self::to_strip`], by the agent whose signature is replaced.
    pub by_signer: BTreeMap<Option<Uuid>, Rows>,
    /// Of [`Self::to_strip`], rows whose stored vector is cleared.
    pub vectors: u64,
    /// Of [`Self::to_strip`], rows whose new body names [`NO_TITLE`].
    pub untitled: u64,
    pub withheld: u64,
    /// Left alone: licensed, or holding no text.
    pub left: BTreeMap<&'static str, u64>,
    /// Left alone while holding text no licence is shown to permit: what this
    /// verb does not take and someone still has to settle.
    pub held: BTreeMap<&'static str, Held>,
    /// The keys of the signers of [`Self::by_signer`] and [`Self::held`].
    pub keys: BTreeMap<Uuid, Keys>,
    /// The distinct prompt snapshots read for them.
    pub snapshots: usize,
    /// Every row of [`Self::held`]: the hash of the text it holds, and its
    /// label.
    held_rows: BTreeMap<Uuid, (String, &'static str)>,
    /// Every unlicensed BARE row by signer.
    pub bare: BTreeMap<String, Bare>,
    /// Figure rows holding an image or caption (never touched).
    pub figures: i64,
}

/// The rows held for one reason.
#[derive(Debug, Default, Clone)]
pub struct Held {
    pub rows: Tally,
    /// Rows by the signer they name, if any: a claim, not a proof.
    pub signers: BTreeMap<Option<Uuid>, Rows>,
}

/// One signer's rows, and how many of them each kind of key proves
/// ([`Proof::Proven`]); the others are not proven, or were not asked.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Rows {
    pub n: u64,
    pub enrolled: u64,
    pub own: u64,
}

impl Rows {
    fn add(&mut self, proof: Option<Proof>) {
        self.n += 1;
        if let Some(Proof::Proven { enrolled }) = proof {
            self.enrolled += u64::from(enrolled);
            self.own += u64::from(!enrolled);
        }
    }
}

/// How many signing keys an agent has or had, whatever their status, and how
/// many of them are declared `seed-derived` or recognised as derived
/// (`Holder::gives`). A derivation from something no longer recorded is not
/// recognised, so `computable` may be too low.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Keys {
    pub all: usize,
    pub computable: usize,
}

impl std::fmt::Display for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.computable, self.all) {
            (_, 0) => f.write_str("no signing key"),
            (0, _) => f.write_str("key not known to be computable"),
            (c, all) if c == all => f.write_str("key computable"),
            (c, all) => write!(f, "{c} of {all} keys computable"),
        }
    }
}

/// The rows of one [`Basis`].
#[derive(Debug, Default, Clone)]
pub struct Answered {
    pub rows: Tally,
    /// The distinct paper rows that answered.
    pub papers: HashSet<Uuid>,
    /// Rows by canonical document key.
    pub keys: BTreeMap<String, u64>,
}

/// Keys and their row counts, most rows first.
fn most_rows_first<'a>(
    keys: impl IntoIterator<Item = (&'a String, &'a u64)>,
) -> Vec<(&'a String, &'a u64)> {
    let mut keys: Vec<_> = keys.into_iter().collect();
    keys.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    keys
}

/// One signer's unlicensed BARE rows.
#[derive(Debug, Default, Clone)]
pub struct Bare {
    /// Whether `--bare-signer` names it.
    pub named: bool,
    pub rows: Tally,
    /// Of `rows`, those whose old signature does not prove the signer.
    pub unproven: u64,
}

/// The keys of one agent, as [`admitted_signature_keys`] reads them.
#[derive(Debug, Default)]
struct AgentKeys {
    /// `agents.public_key`, when it is a signature verifier.
    bare: Option<Vec<u8>>,
    /// `agents.public_key`, when it is `seed-derived`: it verifies nothing.
    seed: Option<Vec<u8>>,
    /// (key, type, status, valid from, valid until) of each `agent_keys` row.
    rows: Vec<KeyRow>,
}

type KeyRow = (
    Vec<u8>,
    String,
    String,
    DateTime<Utc>,
    Option<DateTime<Utc>>,
);

/// The keys that may prove a signer.
#[derive(Debug, Default)]
struct SignerKeys {
    of: HashMap<Uuid, AgentKeys>,
    /// Those of them that are some agent's `seed-derived` or placeholder key,
    /// whatever row carries them: anyone can compute the private half of the
    /// first, and the second has none. And those of small order.
    no_proof: HashSet<Vec<u8>>,
    /// Those of them that [`Holder::gives`].
    derived: HashSet<Vec<u8>>,
    /// The distinct (agent, model, prompt hash) read of their holders.
    snapshots: usize,
}

impl SignerKeys {
    fn count(&self, agent: Uuid) -> Keys {
        let keys: HashSet<&Vec<u8>> = self
            .of
            .get(&agent)
            .into_iter()
            .flat_map(|own| {
                let own_key = own.bare.iter().chain(&own.seed);
                own_key.chain(own.rows.iter().map(|row| &row.0))
            })
            .collect();
        let computable = |key: &&&Vec<u8>| {
            self.no_proof.contains(key.as_slice()) || self.derived.contains(key.as_slice())
        };
        Keys {
            all: keys.len(),
            computable: keys.iter().filter(computable).count(),
        }
    }
}

/// An agent holding a key, and what its row records that a key may be derived
/// from.
#[derive(Debug, sqlx::FromRow)]
struct Holder {
    id: Uuid,
    public_key: Vec<u8>,
    key_kind: String,
    display_name: Option<String>,
    orcid: Option<String>,
    llm_model: Option<String>,
    llm_prompt_hash: Option<String>,
    /// The (model, prompt hash) of each of its prompt snapshots.
    #[sqlx(skip)]
    prompts: Vec<(String, String)>,
}

/// The spellings of an ORCID iD a key may have been derived from: as recorded,
/// bare, and as a URL.
fn orcid_forms(recorded: &str) -> Vec<String> {
    let recorded = recorded.trim();
    let bare = recorded.trim_end_matches('/');
    let bare = bare.rsplit('/').next().unwrap_or(bare).to_ascii_uppercase();
    vec![
        recorded.to_string(),
        format!("https://orcid.org/{bare}"),
        format!("http://orcid.org/{bare}"),
        bare,
    ]
}

impl Holder {
    /// Whether `key` is the one this agent's recorded name (as an author's or
    /// an organisation's), ORCID or model and prompt hash gives. `key_kind`
    /// does not say so of every such key: rows older than it read `ed25519`.
    /// Recognition is PARTIAL, and meant to be: a `false` does not say that only
    /// its holder has the key. `--marker-signer` and `--bare-signer` are what
    /// keeps a signer the operator has not vouched for out of a run.
    fn gives(&self, key: &[u8]) -> bool {
        let org = self
            .display_name
            .as_deref()
            .map(|name| format!("org:{}", name.trim()));
        let orcids = self.orcid.as_deref().map(orcid_forms).unwrap_or_default();
        let recorded = self.llm_model.as_ref().zip(self.llm_prompt_hash.as_ref());
        let mut prompts = recorded
            .into_iter()
            .chain(self.prompts.iter().map(|(model, hash)| (model, hash)));
        derived_key_evidence(key, self.display_name.as_deref(), None).0
            || derived_key_evidence(key, org.as_deref(), None).0
            || orcids
                .iter()
                .any(|orcid| derived_key_evidence(key, None, Some(orcid)).1)
            || prompts.any(|(model, hash)| {
                [hash.clone(), hash.trim().to_ascii_lowercase()]
                    .iter()
                    .any(|hash| {
                        let derived = keypair_from_llm_agent_prehashed(model, hash);
                        derived.public_key().as_slice() == key
                    })
            })
    }
}

/// Whether `key` is a built-in default: the document ingest's, or a system
/// agent's from before it had one of its own.
fn is_builtin_key(key: &[u8]) -> bool {
    derived_key_evidence(key, Some(LEGACY_DEFAULT_SIGNER_NAME), None).0
        || SystemAgentRole::REGISTRABLE
            .iter()
            .any(|role| role.legacy_public_key().as_slice() == key)
}

/// Whether `key` is a small-order point: one signature under it can be valid for
/// any message, so none needs a private key.
fn is_small_order_key(key: &[u8]) -> bool {
    <&[u8; 32]>::try_from(key)
        .ok()
        .and_then(|key| VerifyingKey::from_bytes(key).ok())
        .is_some_and(|key| key.is_weak())
}

async fn read_keys(conn: &mut PgConnection, agents: &BTreeSet<Uuid>) -> anyhow::Result<SignerKeys> {
    let agents: Vec<Uuid> = agents.iter().copied().collect();
    let mut out = SignerKeys::default();
    type Row = (
        Uuid,
        Vec<u8>,
        String,
        String,
        DateTime<Utc>,
        Option<DateTime<Utc>>,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT k.agent_id, k.public_key, lower(btrim(k.key_type)), lower(btrim(k.status)), \
                k.valid_from, k.valid_until \
           FROM public.agent_keys k \
          WHERE k.agent_id = ANY($1) \
            AND lower(btrim(k.key_type)) IN ('signing', 'identity-legacy') \
          ORDER BY k.created_at, k.id",
    )
    .bind(&agents)
    .fetch_all(&mut *conn)
    .await?;
    let enrolled: Vec<&[u8]> = rows.iter().map(|row| row.1.as_slice()).collect();
    // The agents themselves, and those whose own key one of them enrolled.
    let mut holders: Vec<Holder> = sqlx::query_as(
        "SELECT id, public_key, key_kind, display_name, orcid, \
                properties->>'llm_model' AS llm_model, \
                properties->>'llm_prompt_hash' AS llm_prompt_hash \
           FROM public.agents WHERE id = ANY($1) OR public_key = ANY($2)",
    )
    .bind(&agents)
    .bind(&enrolled)
    .fetch_all(&mut *conn)
    .await?;
    let ids: Vec<Uuid> = holders.iter().map(|h| h.id).collect();
    let snapshots: Vec<(Uuid, String, String)> = sqlx::query_as(
        "SELECT DISTINCT s.agent_id, s.model, s.prompt_hash \
           FROM public.agent_prompt_snapshots s WHERE s.agent_id = ANY($1)",
    )
    .bind(&ids)
    .fetch_all(&mut *conn)
    .await?;
    out.snapshots = snapshots.len();
    let mut prompts: HashMap<Uuid, Vec<(String, String)>> = HashMap::new();
    for (agent, model, hash) in snapshots {
        prompts.entry(agent).or_default().push((model, hash));
    }
    for holder in &mut holders {
        holder.prompts = prompts.remove(&holder.id).unwrap_or_default();
    }
    for (agent, key, key_type, status, from, until) in rows {
        let keys = out.of.entry(agent).or_default();
        keys.rows.push((key, key_type, status, from, until));
    }
    for holder in &holders {
        if holder.key_kind != "ed25519" {
            out.no_proof.insert(holder.public_key.clone());
            if holder.key_kind == KEY_KIND_SEED_DERIVED && agents.contains(&holder.id) {
                out.of.entry(holder.id).or_default().seed = Some(holder.public_key.clone());
            }
        } else if agents.contains(&holder.id) {
            out.of.entry(holder.id).or_default().bare = Some(holder.public_key.clone());
        }
    }
    for (agent, own) in &out.of {
        for key in own.bare.iter().chain(own.rows.iter().map(|row| &row.0)) {
            let gives = |h: &Holder| (h.id == *agent || h.public_key == *key) && h.gives(key);
            if is_small_order_key(key) {
                out.no_proof.insert(key.clone());
            }
            if is_builtin_key(key) || holders.iter().any(gives) {
                out.derived.insert(key.clone());
            }
        }
    }
    Ok(out)
}

/// Whether a row's signature proves the agent its `signer_id` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Proof {
    /// Under a `signing` key enrolled for that agent, or only under the
    /// agent's own key (`agents.public_key`, now or as recorded when keys were
    /// first enrolled).
    Proven {
        enrolled: bool,
    },
    Unsigned,
    /// Under no key of that agent.
    NoKey,
    /// Under a key anyone can compute.
    Computable,
    /// Under a key derived from what is recorded of an agent.
    Derived,
    /// Under a key of that agent the signature verifiers do not admit for the
    /// row's date.
    NotAdmitted,
}

impl Proof {
    /// By the rule of the claim and edge verifiers
    /// ([`admitted_signature_keys`]) at the row's `created_at`: a revoked or
    /// pending key admits nothing, a rotated one only inside its window.
    fn of(r: &EvidenceRow, keys: &SignerKeys) -> Self {
        let (Some(signer), Some(signature)) = (r.signer_id, &r.signature) else {
            return Self::Unsigned;
        };
        let (Ok(hash), Ok(signature)) = (
            <[u8; 32]>::try_from(r.content_hash.as_slice()),
            <[u8; 64]>::try_from(signature.as_slice()),
        ) else {
            return Self::NoKey;
        };
        let signed_by = |key: &[u8]| {
            <[u8; 32]>::try_from(key).is_ok_and(|key| {
                matches!(
                    SignatureVerifier::verify_entity(
                        &key,
                        SignedEntity::Evidence,
                        &hash,
                        &signature
                    ),
                    Ok(Some(_))
                )
            })
        };
        let Some(own) = keys.of.get(&signer) else {
            return Self::NoKey;
        };
        let Some(key) = own
            .bare
            .iter()
            .chain(&own.seed)
            .chain(own.rows.iter().map(|row| &row.0))
            .find(|key| signed_by(key))
        else {
            return Self::NoKey;
        };
        if keys.no_proof.contains(key) {
            return Self::Computable;
        }
        if keys.derived.contains(key) {
            return Self::Derived;
        }
        let rows: Vec<KeyLifecycle<'_>> = own
            .rows
            .iter()
            .map(|(key, key_type, status, from, until)| KeyLifecycle {
                public_key: key,
                key_type,
                status,
                valid_from: *from,
                valid_until: *until,
            })
            .collect();
        let admitted = admitted_signature_keys(&rows, own.bare.as_deref(), r.created_at);
        let mut by_key = admitted
            .iter()
            .filter(|a| a.key == key.as_slice())
            .peekable();
        if by_key.peek().is_none() {
            return Self::NotAdmitted;
        }
        Self::Proven {
            enrolled: by_key.any(|a| a.kind == "signing"),
        }
    }

    /// The label a row without a proof is held under.
    const fn holds(self) -> Option<&'static str> {
        match self {
            Self::Proven { .. } => None,
            Self::Unsigned => Some("not provably its signer's: unsigned"),
            Self::NoKey => Some("not provably its signer's: signed under no key of that agent"),
            Self::Computable => {
                Some("not provably its signer's: signed under a key anyone can compute")
            }
            Self::Derived => Some(
                "not provably its signer's: signed under a key derived from a recorded name, \
                 ORCID or model, or a former default",
            ),
            Self::NotAdmitted => Some(
                "not provably its signer's: signed under a key of that agent that is revoked, \
                 pending, or outside its window at the row's date",
            ),
        }
    }
}

impl Census {
    /// Rows left alone that still hold text no licence is shown to permit.
    #[must_use]
    pub fn still_holding(&self) -> u64 {
        self.held.values().map(|h| h.rows.n).sum()
    }

    fn hold(
        &mut self,
        label: &'static str,
        id: Uuid,
        text_hash: &[u8],
        signer: Option<Uuid>,
        proof: Option<Proof>,
    ) {
        let held = self.held.entry(label).or_default();
        held.rows.add(id);
        held.signers.entry(signer).or_default().add(proof);
        self.held_rows.insert(id, (hex::encode(text_hash), label));
    }

    /// The rows each committed batch of an apply takes: a batch reads the next
    /// `size` literature rows, and one that strips none of them does not count
    /// towards `max`.
    #[must_use]
    pub fn batches(&self, size: usize, max: Option<usize>) -> Vec<Vec<Uuid>> {
        let mut out: BTreeMap<usize, Vec<Uuid>> = BTreeMap::new();
        for (id, position) in &self.position {
            out.entry(position / size.max(1)).or_default().push(*id);
        }
        out.into_values().take(max.unwrap_or(usize::MAX)).collect()
    }

    /// Over the signers named, the ids `batches` take, and every row to strip,
    /// in id order: its id and everything its verdict rests on
    /// (`Strip::fingerprint`).
    #[must_use]
    pub fn digest(&self, batches: &[Vec<Uuid>]) -> String {
        let mut h = blake3::Hasher::new();
        for signers in [&self.named.bare, &self.named.marker] {
            h.update(&(signers.len() as u64).to_le_bytes());
            for signer in signers {
                h.update(signer.as_bytes());
            }
        }
        h.update(&(batches.iter().map(Vec::len).sum::<usize>() as u64).to_le_bytes());
        for id in batches.iter().flatten() {
            h.update(id.as_bytes());
        }
        for (id, fingerprint) in &self.confirmed {
            h.update(id.as_bytes());
            h.update(fingerprint);
        }
        h.finalize().to_hex().to_string()
    }

    /// A line for each signer, most rows first: its rows, its keys, and which
    /// kind of key proves those of its rows that are proven.
    fn signer_lines(&self, indent: &str, signers: &BTreeMap<Option<Uuid>, Rows>) -> Vec<String> {
        let mut signers: Vec<_> = signers.iter().collect();
        signers.sort_by_key(|(_, rows)| std::cmp::Reverse(rows.n));
        let line = |(signer, rows): (&Option<Uuid>, &Rows)| {
            let Some(agent) = signer else {
                return format!("{indent}no signer: {} row(s)", rows.n);
            };
            let keys = self.keys.get(agent).copied().unwrap_or_default();
            let mut line = format!("{indent}{agent}: {} row(s), {keys}", rows.n);
            for (n, by) in [
                (rows.enrolled, "an enrolled key"),
                (rows.own, "only the agent's own key"),
            ] {
                if n > 0 {
                    line.push_str(&format!("; {n} proven by {by}"));
                }
            }
            line
        };
        signers.into_iter().map(line).collect()
    }

    fn read_licences(&mut self, s: &Strip) {
        let texts: BTreeSet<_> = s
            .read
            .iter()
            .filter_map(|p| Some((p.reading, p.licence.clone()?)))
            .collect();
        for text in texts {
            *self.licences.entry(text).or_default() += 1;
        }
    }

    fn answer(&mut self, s: &Strip) {
        let a = self.by_basis.entry(s.basis).or_default();
        a.rows.add(s.id);
        a.papers.extend(&s.answered_by);
        *a.keys.entry(s.key.clone()).or_default() += 1;
    }

    fn add_bare(&mut self, named: bool, s: &Strip) {
        let entry = self.bare.entry(s.signer()).or_default();
        entry.named = named;
        entry.rows.add(s.id);
        entry.unproven += u64::from(s.proof.holds().is_some());
    }
}

/// The census, on a read-only snapshot.
///
/// # Errors
/// A statement fails (including `statement_timeout`).
pub async fn census(
    conn: &mut PgConnection,
    named: &Named,
    statement_timeout: &str,
) -> anyhow::Result<Census> {
    let mut tx = conn.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('statement_timeout', $1, true)")
        .bind(statement_timeout)
        .execute(&mut *tx)
        .await?;
    let papers = read_papers(&mut tx).await?;
    let mut c = Census {
        figures: sqlx::query_scalar(
            "SELECT count(*) FROM public.evidence ev \
              WHERE ev.properties->>'type' = 'figure' \
                AND (ev.raw_content IS NOT NULL \
                     OR btrim(COALESCE(ev.properties->>'caption', '')) <> '')",
        )
        .fetch_one(&mut *tx)
        .await?,
        named: named.clone(),
        ..Census::default()
    };
    let mut after = Uuid::nil();
    let mut read = 0;
    loop {
        let rows = page(&mut tx, after, MAX_BATCH).await?;
        let Some(last) = rows.last() else { break };
        after = last.id;
        let verdicts = judge(&mut tx, &papers, named, rows).await?;
        // One for each row, in order.
        for (position, v) in (read..).zip(verdicts) {
            read = position + 1;
            match v {
                Verdict::Withheld => c.withheld += 1,
                Verdict::Leave(label) => *c.left.entry(label).or_default() += 1,
                Verdict::Held(label, id, text, signer) => c.hold(label, id, &text, signer, None),
                Verdict::Kept(label, s) => {
                    c.hold(
                        label,
                        s.id,
                        &s.old_content_hash,
                        s.old_signer,
                        Some(s.proof),
                    );
                    c.read_licences(&s);
                    if s.kind == "bare" {
                        let named = s.old_signer.is_some_and(|a| named.bare.contains(&a));
                        c.add_bare(named, &s);
                    }
                    if label == s.basis.label() {
                        c.answer(&s);
                    }
                }
                Verdict::Strip(s) => {
                    c.read_licences(&s);
                    if s.kind == "bare" {
                        c.add_bare(true, &s);
                    }
                    c.to_strip += 1;
                    c.confirmed.insert(s.id, s.fingerprint());
                    c.position.insert(s.id, position);
                    *c.by_kind.entry(s.kind).or_default() += 1;
                    c.answer(&s);
                    c.by_signer
                        .entry(s.old_signer)
                        .or_default()
                        .add(Some(s.proof));
                    c.vectors += u64::from(s.had_vector);
                    c.untitled += u64::from(s.untitled);
                }
            }
        }
    }
    let held = c.held.values().flat_map(|h| h.signers.keys());
    let signers = held.chain(c.by_signer.keys());
    let signers: BTreeSet<Uuid> = signers.copied().flatten().collect();
    let keys = read_keys(&mut tx, &signers).await?;
    c.keys = signers.iter().map(|a| (*a, keys.count(*a))).collect();
    c.snapshots = keys.snapshots;
    tx.rollback().await?;
    Ok(c)
}

/// The census as printed lines.
#[must_use]
pub fn describe(c: &Census) -> Vec<String> {
    let mut out = vec![format!("to_strip: {}", c.to_strip)];
    for (kind, n) in &c.by_kind {
        out.push(format!("  {kind}: {n}"));
    }
    out.push("  by the signer replaced:".to_string());
    out.extend(c.signer_lines("    ", &c.by_signer));
    out.push("  bare Page/Full document rows, by signer:".to_string());
    for (signer, b) in &c.bare {
        let named = if b.named {
            "named"
        } else {
            "NOT NAMED, left alone"
        };
        out.push(format!(
            "    {signer} [{named}]: {}; {} not provably its own",
            b.rows.show(),
            b.unproven
        ));
    }
    out.push(format!("  stored vectors cleared: {}", c.vectors));
    out.push(format!(
        "  new bodies saying \"{NO_TITLE}\": {}",
        c.untitled
    ));
    for holds in [false, true] {
        out.push(if holds {
            "NOT in to_strip, held until a licence is recorded on the paper row:".to_string()
        } else {
            "  by what says no licence permits them:".to_string()
        });
        for basis in Basis::ALL.into_iter().filter(|b| b.holds() == holds) {
            let none = Answered::default();
            let a = c.by_basis.get(&basis).unwrap_or(&none);
            out.push(format!(
                "    {}: {} row(s), {} paper(s), {} key(s)",
                basis.label(),
                a.rows.n,
                a.papers.len(),
                a.keys.len()
            ));
            if a.rows.n == 0 {
                continue;
            }
            let keys: Vec<String> = most_rows_first(&a.keys)
                .into_iter()
                .take(SAMPLE)
                .map(|(key, n)| format!("{key:?} ({n})"))
                .collect();
            let ids: Vec<String> = a.rows.sample.iter().map(Uuid::to_string).collect();
            out.push(format!("      keys, e.g. {}", keys.join(", ")));
            out.push(format!("      rows, e.g. {}", ids.join(", ")));
        }
    }
    out.push(format!(
        "licence texts recorded for the rows above and the rows held: {}",
        c.licences.len()
    ));
    for ((reading, text), n) in &c.licences {
        out.push(format!("  {text:?}: {n} row(s), {}", reading.label()));
    }
    // Several works can share such a key (a page's URL), and then one paper
    // row answers for all of them: every key is listed, not a sample.
    // A key is under one basis, unless it is a placeholder.
    let odd = most_rows_first(
        c.by_basis
            .values()
            .flat_map(|a| &a.keys)
            .filter(|(key, _)| !is_bare_doi(key) && !is_placeholder_document_key(key)),
    );
    out.push(format!(
        "keys of the rows above that are neither a DOI nor a placeholder: {} key(s), {} row(s)",
        odd.len(),
        odd.iter().map(|(_, n)| **n).sum::<u64>()
    ));
    for (key, n) in odd {
        out.push(format!("  {key:?}: {n}"));
    }
    out.push(format!("already without a passage: {}", c.withheld));
    out.push("left alone, licensed or holding no text:".to_string());
    for (label, n) in &c.left {
        out.push(format!("  {label}: {n}"));
    }
    out.push(format!(
        "left alone, STILL HOLDING text no licence is shown to permit: {}",
        c.still_holding()
    ));
    for (label, h) in &c.held {
        out.push(format!("  {label}: {}", h.rows.show()));
        let distinct = h.signers.keys().flatten().count();
        out.push(format!("    signers named: {distinct}"));
        out.extend(c.signer_lines("      ", &h.signers));
    }
    out.push(format!(
        "distinct prompt snapshots read for the signers of the rows to strip and held: {}",
        c.snapshots
    ));
    out.push(format!(
        "figure rows holding an image or caption (never touched here): {}",
        c.figures
    ));
    out
}

struct Manifest {
    file: File,
    path: PathBuf,
}

impl Manifest {
    fn create_new(path: &Path, header: &Value) -> anyhow::Result<Self> {
        let file = super::create_private(path)
            .with_context(|| format!("creating manifest {}", path.display()))?;
        let mut m = Self {
            file,
            path: path.to_path_buf(),
        };
        m.append(std::slice::from_ref(header))?;
        let dir = path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        File::open(dir)
            .and_then(|d| d.sync_all())
            .with_context(|| format!("fsync of {}", dir.display()))?;
        Ok(m)
    }

    fn append(&mut self, lines: &[Value]) -> anyhow::Result<()> {
        let mut text = String::new();
        for v in lines {
            text.push_str(&serde_json::to_string(v)?);
            text.push('\n');
        }
        self.file.write_all(text.as_bytes())?;
        self.file
            .sync_all()
            .with_context(|| format!("fsync of {}", self.path.display()))
    }
}

/// What a run did.
#[derive(Debug, Default, Clone)]
pub struct Report {
    pub census: Census,
    pub batches_committed: usize,
    pub stripped: u64,
    /// Rows left for another run: not in the opening census, or not resting on
    /// what they rested on there.
    pub late: u64,
    /// Rows left for another run, as that census read them: in none of this
    /// run's batches, and read by one because rows before them are gone.
    pub shifted: u64,
    /// A batch that failed (the run stops there; earlier batches stand).
    pub batch_failure: Option<String>,
}

/// The census, then (under `--apply`) the batches.
///
/// # Errors
/// The census fails; under `--apply`, the key is refused, another run holds
/// the lock, `--expect-count` is not the census's `to_strip`, or the manifest
/// cannot be written. A failed BATCH is reported in [`Report::batch_failure`].
pub async fn run(
    pool: &PgPool,
    o: &Options,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<Report> {
    let signing = if o.apply {
        let (path, agent) = o
            .signing_key_file
            .as_ref()
            .zip(o.signer)
            .ok_or_else(|| anyhow!("validated"))?;
        let key = read_key_file(path)?;
        require_admitted(pool, agent, &key.public_key()).await?;
        Some((key, agent))
    } else {
        None
    };
    let mut conn = pool.acquire().await?;
    let Some((key, agent)) = signing else {
        let c = census(&mut conn, &o.named, &o.statement_timeout).await?;
        for line in describe(&c) {
            writeln!(out, "{line}")?;
        }
        let batches = c.batches(o.batch_size, o.max_batches);
        let limit = o
            .max_batches
            .map_or_else(String::new, |m| format!(" --max-batches {m}"));
        let limit = format!(" --batch-size {}{limit}", o.batch_size);
        writeln!(
            out,
            "an apply with{limit} takes {} of these row(s), in {} batch(es):",
            batches.iter().map(Vec::len).sum::<usize>(),
            batches.len()
        )?;
        for (n, batch) in batches.iter().enumerate() {
            for id in batch {
                writeln!(out, "  batch {}: {id}", n + 1)?;
            }
        }
        writeln!(
            out,
            "DRY RUN: read-only; nothing was written. --apply --expect-count {} --confirm-strip {}{}{limit} --manifest-out \
             <new file> --signing-key-file <file> --signer <agent> --reason <text> strips the \
             rows listed. Read the sample bare rows before naming a signer with --bare-signer, and \
             name a --marker-signer only when its key is known to be its holder's alone: \
             \"key not known to be computable\" does not say so. \
             The graph cannot give a stripped passage back.",
            c.to_strip,
            c.digest(&batches),
            o.named.flags()
        )?;
        return Ok(Report {
            census: c,
            ..Report::default()
        });
    };
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock(hashtextextended($1, 0))")
        .bind(LOCK_NAME)
        .fetch_one(&mut *conn)
        .await?;
    if !locked {
        bail!("refusing: another run holds `{LOCK_NAME}`; nothing was written");
    }
    let result = apply(&mut conn, o, &key, agent, session_user, out).await;
    let _ = sqlx::query("SELECT pg_advisory_unlock(hashtextextended($1, 0))")
        .bind(LOCK_NAME)
        .execute(&mut *conn)
        .await;
    result
}

async fn apply(
    conn: &mut PgConnection,
    o: &Options,
    key: &AgentSigner,
    agent: Uuid,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<Report> {
    let c = census(conn, &o.named, &o.statement_timeout).await?;
    for line in describe(&c) {
        writeln!(out, "{line}")?;
    }
    let expect = o.expect_count.ok_or_else(|| anyhow!("validated"))?;
    if expect != c.to_strip {
        bail!(
            "refusing --apply: --expect-count {expect} is not the census's to_strip {}; re-run \
             the dry run. Nothing was written",
            c.to_strip
        );
    }
    let batches = c.batches(o.batch_size, o.max_batches);
    let digest = c.digest(&batches);
    if o.confirm_strip.as_deref() != Some(digest.as_str()) {
        bail!(
            "refusing --apply: --confirm-strip is not the digest of the rows this run would \
             strip: a signer named, a row, its batch, its text, its new body, or a paper or \
             licence it rests on is not what the dry run showed; re-run it. \
             Nothing was written"
        );
    }
    let path = o
        .manifest_out
        .as_ref()
        .ok_or_else(|| anyhow!("validated"))?;
    let mut manifest = Manifest::create_new(
        path,
        &json!({
            "manifest": OPERATION,
            "version": VERSION,
            "created_at": Utc::now().to_rfc3339(),
            "session_user": session_user,
            "reason": o.reason,
            "census_to_strip": c.to_strip,
            "census_digest": digest,
            "bare_signers": o.named.bare,
            "marker_signers": o.named.marker,
            "signer_id": agent,
            "signer_public_key": hex::encode(key.public_key()),
        }),
    )?;
    let mut report = Report {
        census: c,
        ..Report::default()
    };
    // The rows of those batches and no other, whatever is inserted meanwhile. A
    // limited run ends with the last of them; another reads every row, to count
    // what became strippable.
    let confirmed: Confirmed = batches
        .iter()
        .flatten()
        .filter_map(|id| Some((*id, *report.census.confirmed.get(id)?)))
        .collect();
    let end = confirmed.last_key_value().map(|(id, _)| *id);
    let mut after = Uuid::nil();
    while o
        .max_batches
        .is_none_or(|m| report.batches_committed < m && end.is_some_and(|end| after < end))
    {
        let number = report.batches_committed + 1;
        let audit = (number == 1).then_some(session_user);
        let shown = &report.census.confirmed;
        let batch = batch_from(
            conn,
            o,
            key,
            agent,
            after,
            &confirmed,
            shown,
            audit,
            &mut manifest,
        );
        match batch.await {
            Ok(None) => break,
            Ok(Some(b)) => {
                after = b.last;
                report.late += b.late;
                report.shifted += b.shifted;
                if b.stripped > 0 {
                    manifest.append(&[json!({ "committed_batch": number })])?;
                    report.batches_committed = number;
                    report.stripped += b.stripped;
                }
            }
            Err(e) => {
                report.batch_failure = Some(format!("batch {number}: {e:#}"));
                break;
            }
        }
    }
    writeln!(
        out,
        "APPLIED: {} row(s) stripped and re-signed by {agent} in {} committed batch(es); \
         manifest {}. Check with verify-evidence-strip --manifest",
        report.stripped,
        report.batches_committed,
        path.display()
    )?;
    if report.late > 0 {
        writeln!(
            out,
            "{} row(s) became strippable or changed after the confirmed census: left for \
             another run",
            report.late
        )?;
    }
    if report.shifted > 0 {
        writeln!(
            out,
            "{} row(s) unchanged since the confirmed census moved into this run's pages from a \
             later batch: left for another run",
            report.shifted
        )?;
    }
    if let Some(f) = &report.batch_failure {
        writeln!(
            out,
            "STOPPED on a failed batch (rolled back; earlier batches stand): {f}"
        )?;
    }
    Ok(report)
}

/// What one page came to.
struct Batch {
    last: Uuid,
    stripped: u64,
    late: u64,
    shifted: u64,
}

/// Strip what the next page of literature rows holds of `confirmed`, which is
/// all or part of what the census showed (`shown`). `None` past the last page.
#[allow(clippy::too_many_arguments)]
async fn batch_from(
    conn: &mut PgConnection,
    o: &Options,
    key: &AgentSigner,
    agent: Uuid,
    after: Uuid,
    confirmed: &Confirmed,
    shown: &Confirmed,
    audit: Option<&str>,
    manifest: &mut Manifest,
) -> anyhow::Result<Option<Batch>> {
    let mut tx = conn.begin().await?;
    // Each read after the locks must see what the locks waited for.
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "SELECT set_config('lock_timeout', $1, true), set_config('statement_timeout', $2, true)",
    )
    .bind(&o.lock_timeout)
    .bind(&o.statement_timeout)
    .execute(&mut *tx)
    .await?;
    let papers = read_papers(&mut tx).await?;
    let rows = page(&mut tx, after, o.batch_size).await?;
    let Some(last) = rows.last().map(|r| r.id) else {
        return Ok(None);
    };
    let (found, others) = strips(judge(&mut tx, &papers, &o.named, rows).await?)
        .into_iter()
        .partition::<Vec<_>, _>(|s| s.is_confirmed(confirmed));
    let shifted = others.iter().filter(|s| s.is_confirmed(shown)).count();
    let mut done = Batch {
        last,
        stripped: 0,
        late: (others.len() - shifted) as u64,
        shifted: shifted as u64,
    };
    if found.is_empty() {
        return Ok(Some(done));
    }
    // Lock the rows, then the paper rows their verdicts rest on, then judge
    // again in LATER statements: a seal or a licence that committed while this
    // waited is invisible to the locking statement's snapshot, and one still
    // being written holds its row until it commits.
    let ids: Vec<Uuid> = found.iter().map(|s| s.id).collect();
    let relied_on: BTreeSet<Uuid> = found
        .iter()
        .flat_map(|s| s.read.iter().map(|p| p.id))
        .collect();
    for (sql, ids) in [
        (
            "SELECT 1 FROM public.evidence WHERE id = ANY($1) ORDER BY id FOR UPDATE",
            &ids,
        ),
        (
            "SELECT 1 FROM public.papers WHERE id = ANY($1) ORDER BY id FOR SHARE",
            &relied_on.into_iter().collect(),
        ),
    ] {
        sqlx::query(sql).bind(ids).execute(&mut *tx).await?;
    }
    refuse_open_writers(&mut tx).await?;
    let papers = read_papers(&mut tx).await?;
    let locked: Vec<EvidenceRow> = sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM public.evidence ev WHERE ev.id = ANY($1) ORDER BY ev.id"
    ))
    .bind(&ids)
    .fetch_all(&mut *tx)
    .await?;
    let held = locked.clone();
    let (todo, changed) = strips(judge(&mut tx, &papers, &o.named, locked).await?)
        .into_iter()
        .partition::<Vec<_>, _>(|s| s.is_confirmed(confirmed));
    done.late += changed.len() as u64;
    if todo.is_empty() {
        return Ok(Some(done));
    }
    let mut lines = Vec::with_capacity(todo.len());
    let (mut ids, mut bodies, mut hashes, mut signatures) = (vec![], vec![], vec![], vec![]);
    for s in &todo {
        let hash = ContentHasher::hash(s.body.as_bytes());
        lines.push(json!({
            "evidence_id": s.id,
            "claim_id": s.claim,
            "kind": s.kind,
            "passage_blake3": s.passage_hash,
            "old_content_hash": hex::encode(&s.old_content_hash),
            "old_signer_id": s.old_signer,
            "old_signature": s.old_signature.as_ref().map(hex::encode),
            "new_content_hash": hex::encode(hash),
        }));
        ids.push(s.id);
        bodies.push(s.body.as_str());
        signatures.push(key.sign_entity(SignedEntity::Evidence, &hash).to_vec());
        hashes.push(hash.to_vec());
    }
    let n = sqlx::query(
        "UPDATE public.evidence ev \
            SET raw_content = n.body, content_hash = n.hash, signature = n.sig, \
                signer_id = $5, embedding = NULL, embedding_3072 = NULL \
           FROM unnest($1::uuid[], $2::text[], $3::bytea[], $4::bytea[]) \
                AS n(id, body, hash, sig) \
          WHERE ev.id = n.id",
    )
    .bind(&ids)
    .bind(&bodies)
    .bind(&hashes)
    .bind(&signatures)
    .bind(agent)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n != todo.len() as u64 {
        bail!("{n} of {} row(s) updated; rolled back", todo.len());
    }
    // The rows are locked, so no vector of the removed text is added after this.
    sqlx::query("DELETE FROM public.evidence_embeddings WHERE evidence_id = ANY($1)")
        .bind(&ids)
        .execute(&mut *tx)
        .await?;
    if let Some(session_user) = audit {
        sqlx::query(
            "INSERT INTO public.security_events (event_type, agent_id, success, details) \
             VALUES ($1, NULL, true, $2)",
        )
        .bind(EVENT_APPLY)
        .bind(json!({
            "reason": o.reason,
            "session_user": session_user,
            "expect_count": o.expect_count,
            "confirm_strip": o.confirm_strip,
            "bare_signers": o.named.bare,
            "marker_signers": o.named.marker,
            "signer_id": agent,
            "manifest": manifest.path.display().to_string(),
        }))
        .execute(&mut *tx)
        .await?;
    }
    let written: HashSet<Uuid> = ids.into_iter().collect();
    let held = held
        .into_iter()
        .filter(|r| written.contains(&r.id))
        .collect();
    recheck(&mut tx, o, confirmed, held).await?;
    manifest.append(&lines)?;
    tx.commit().await?;
    done.stripped = n;
    Ok(Some(done))
}

/// Judge the rows a batch has written again, as it read them, against what is
/// committed now, and refuse unless every verdict still rests on the same. The
/// evidence rows and the paper rows read for them are locked; a paper row or an
/// `asserts` edge that did not exist then is what this looks for. One committed
/// after its own reading, up to the end of the COMMIT, it does not see: only a
/// paused ingest covers that.
async fn recheck(
    conn: &mut PgConnection,
    o: &Options,
    confirmed: &Confirmed,
    rows: Vec<EvidenceRow>,
) -> anyhow::Result<()> {
    // First, so that what is no longer open is visible to the reads after it.
    refuse_open_writers(conn).await?;
    let papers = read_papers(conn).await?;
    let n = rows.len();
    let still = strips(judge(conn, &papers, &o.named, rows).await?)
        .iter()
        .filter(|s| s.is_confirmed(confirmed))
        .count();
    if still != n {
        bail!(
            "what {} row(s) of this batch rest on changed while it ran (a paper, a licence, an \
             `asserts` edge or a signer's key); pause ingest and licence work, then start again \
             from a dry run",
            n - still
        );
    }
    Ok(())
}

/// Refuse while another session has an open write on the tables a licence is
/// read from: what it has written is invisible here, and may be the paper or
/// the `asserts` edge that keeps a passage. Takes no lock itself.
async fn refuse_open_writers(conn: &mut PgConnection) -> anyhow::Result<()> {
    let open: i64 = sqlx::query_scalar(
        "SELECT count(DISTINCT l.virtualtransaction) FROM pg_catalog.pg_locks l \
          WHERE l.locktype = 'relation' AND l.granted \
            AND l.database = (SELECT d.oid FROM pg_catalog.pg_database d \
                               WHERE d.datname = current_database()) \
            AND l.relation IN ('public.papers'::regclass, 'public.edges'::regclass) \
            AND l.mode IN ('RowExclusiveLock', 'ShareRowExclusiveLock', 'ExclusiveLock') \
            AND l.pid IS DISTINCT FROM pg_backend_pid()",
    )
    .fetch_one(&mut *conn)
    .await?;
    if open > 0 {
        bail!(
            "{open} other session(s) have an open write on papers or edges, which may license a \
             row of this batch; pause ingest and licence work, then start again from a dry run"
        );
    }
    Ok(())
}

fn strips(verdicts: Vec<Verdict>) -> Vec<Strip> {
    verdicts
        .into_iter()
        .filter_map(|v| match v {
            Verdict::Strip(s) => Some(*s),
            _ => None,
        })
        .collect()
}

/// What a verification found.
#[derive(Debug, Default, Clone)]
pub struct VerifyReport {
    pub recorded: u64,
    pub verified: u64,
    /// Rows that still hold the body the run read (their batch rolled back).
    pub not_written: u64,
    /// Rows that are gone, changed since, or do not verify.
    pub failed: Vec<Uuid>,
    /// The census's `to_strip` now.
    pub remaining: u64,
    /// The rows left alone that still hold text, and are not accepted.
    pub unaccounted: Tally,
}

/// The rows an operator accepts as they are: the BLAKE3 (hex) of the text
/// accepted, and the reason.
pub type Accepted = BTreeMap<Uuid, (String, String)>;

/// Parse an `--accept-held` file: `<evidence id><TAB><hash><TAB><reason>`
/// lines, the hash being the one [`verify`] prints for the row. Blank lines and
/// `#` comments are skipped.
///
/// # Errors
/// A line without an evidence id, a hash or a reason, or a row named twice.
pub fn parse_accepted(text: &str) -> anyhow::Result<Accepted> {
    let mut out = Accepted::new();
    for (n, line) in text.lines().enumerate() {
        let n = n + 1;
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let mut fields = line.splitn(3, '\t').map(str::trim);
        let mut next = || fields.next().unwrap_or_default();
        let (id, hash, reason) = (next(), next(), next());
        let id: Uuid = id
            .parse()
            .with_context(|| format!("accepted line {n}: the first field is not a row id"))?;
        let hash = hash.to_ascii_lowercase();
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!(
                "accepted line {n}: the second field is not the hash verify-evidence-strip \
                 prints for the row"
            );
        }
        if reason.is_empty() {
            bail!("accepted line {n}: no reason after a second tab");
        }
        if out.insert(id, (hash, reason.to_string())).is_some() {
            bail!("accepted line {n}: row {id} is named twice");
        }
    }
    Ok(out)
}

impl VerifyReport {
    /// 3 when the run is not finished or does not verify, 4 when it is but a
    /// row this verb does not take still holds text no licence is shown to
    /// permit and nobody accepted it, 0 when neither.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        if !self.failed.is_empty() || self.not_written > 0 || self.remaining > 0 {
            3
        } else if self.unaccounted.n > 0 {
            4
        } else {
            0
        }
    }
}

/// Check every row a manifest names (its body hashes to the recorded
/// `content_hash` and the recorded signer's signature over it verifies, the
/// key still admitted for that agent), then print the census: what is left to
/// strip, and what was left alone and why. Read-only.
///
/// # Errors
/// The manifest cannot be read or is not this operation's, its key is not
/// admitted, or a statement fails.
pub async fn verify(
    pool: &PgPool,
    manifest: &Path,
    accepted: &Accepted,
    statement_timeout: &str,
    out: &mut impl Write,
) -> anyhow::Result<VerifyReport> {
    let shown = manifest.display();
    let mut lines =
        BufReader::new(File::open(manifest).with_context(|| format!("reading {shown}"))?).lines();
    let header: Value =
        serde_json::from_str(&lines.next().ok_or_else(|| anyhow!("{shown} is empty"))??)?;
    if header.get("manifest").and_then(Value::as_str) != Some(OPERATION)
        || header.get("version").and_then(Value::as_i64) != Some(VERSION)
    {
        bail!("{shown} is not a version {VERSION} {OPERATION} manifest");
    }
    let text = |v: &Value, k: &str| -> anyhow::Result<String> {
        Ok(v.get(k)
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("a line of {shown} has no {k}"))?
            .to_string())
    };
    let agent: Uuid = text(&header, "signer_id")?.parse()?;
    let key = <[u8; 32]>::try_from(hex::decode(text(&header, "signer_public_key")?)?.as_slice())
        .map_err(|_| anyhow!("{shown}: signer_public_key is not 32 bytes"))?;
    let signers = |k: &str| -> anyhow::Result<BTreeSet<Uuid>> {
        serde_json::from_value(header.get(k).cloned().unwrap_or_default())
            .with_context(|| format!("{shown}: {k}"))
    };
    let named = Named {
        bare: signers("bare_signers")?,
        marker: signers("marker_signers")?,
    };
    require_admitted(pool, agent, &key).await?;
    let mut recorded: Vec<(Uuid, String, String)> = Vec::new();
    for line in lines {
        let v: Value = serde_json::from_str(&line?)?;
        if v.get("evidence_id").is_some() {
            recorded.push((
                text(&v, "evidence_id")?.parse()?,
                text(&v, "old_content_hash")?,
                text(&v, "new_content_hash")?,
            ));
        }
    }
    let mut conn = pool.acquire().await?;
    let mut r = VerifyReport {
        recorded: recorded.len() as u64,
        ..VerifyReport::default()
    };
    type Row = (Uuid, Option<String>, Vec<u8>, Option<Vec<u8>>, Option<Uuid>);
    for chunk in recorded.chunks(MAX_BATCH) {
        let ids: Vec<Uuid> = chunk.iter().map(|(id, _, _)| *id).collect();
        let rows: HashMap<Uuid, Row> = sqlx::query_as::<_, Row>(
            "SELECT id, raw_content, content_hash, signature, signer_id \
               FROM public.evidence WHERE id = ANY($1)",
        )
        .bind(&ids)
        .fetch_all(&mut *conn)
        .await?
        .into_iter()
        .map(|row| (row.0, row))
        .collect();
        for (id, old, new) in chunk {
            let Some((_, body, stored, signature, signer)) = rows.get(id) else {
                r.failed.push(*id);
                continue;
            };
            if hex::encode(stored) == *old {
                r.not_written += 1;
                continue;
            }
            let hash = ContentHasher::hash(body.as_deref().unwrap_or("").as_bytes());
            let signed = signature
                .as_deref()
                .and_then(|s| <[u8; 64]>::try_from(s).ok())
                .is_some_and(|s| {
                    matches!(
                        SignatureVerifier::verify_entity(&key, SignedEntity::Evidence, &hash, &s),
                        Ok(Some(SignatureScheme::V1))
                    )
                });
            if hex::encode(hash) == *new
                && stored.as_slice() == hash.as_slice()
                && *signer == Some(agent)
                && signed
            {
                r.verified += 1;
            } else {
                r.failed.push(*id);
            }
        }
    }
    let now = census(&mut conn, &named, statement_timeout).await?;
    r.remaining = now.to_strip;
    let is_accepted = |id: &Uuid| {
        now.held_rows
            .get(id)
            .zip(accepted.get(id))
            .is_some_and(|((held, _), (accepted, _))| held == accepted)
    };
    for id in now.held_rows.keys().filter(|id| !is_accepted(id)) {
        r.unaccounted.add(*id);
    }
    writeln!(
        out,
        "{} recorded row(s): {} verify under {agent}; {} never written (rolled back); {} \
         missing, changed since or not verifying",
        r.recorded,
        r.verified,
        r.not_written,
        r.failed.len(),
    )?;
    for id in &r.failed {
        writeln!(out, "  FAILED {id}")?;
    }
    for line in describe(&now) {
        writeln!(out, "{line}")?;
    }
    if !accepted.is_empty() {
        let stale = accepted.keys().filter(|id| !is_accepted(id));
        writeln!(
            out,
            "accepted as they are: {} of those row(s); {} accepted row(s) are not among them \
             or hold another text now",
            now.still_holding() - r.unaccounted.n,
            stale.count()
        )?;
    }
    if r.unaccounted.n > 0 {
        writeln!(
            out,
            "NOT accounted for: {}. Each with the BLAKE3 of its text, for --accept-held once \
             that text has been read:",
            r.unaccounted.show()
        )?;
        for (id, (hash, label)) in now.held_rows.iter().filter(|(id, _)| !is_accepted(id)) {
            writeln!(out, "  {id}  {hash}  {label}")?;
        }
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOI: &str = "10.5555/strip.1";

    #[test]
    fn only_a_writers_exact_shape_is_a_passage_to_strip() {
        let marker = format!("Source: A (B) Title (DOI: {DOI}). Passage: 'it's (DOI: x). fine'");
        assert_eq!(
            classify(&marker, DOI, "level_3"),
            Shape::Marker {
                title: "A (B) Title",
                passage: "it's (DOI: x). fine"
            }
        );
        assert_eq!(
            classify("a passage", DOI, "Page 12"),
            Shape::Bare {
                passage: "a passage"
            }
        );
        let withheld =
            withheld_passage_body("T", DOI, "level_3", &"a".repeat(64), Some("CC-BY-NC-4.0"));
        assert_eq!(classify(&withheld, DOI, "level_3"), Shape::Withheld);
        let kept = format!(
            "Source: T (DOI: {DOI}). Locator: level_3. Passage BLAKE3: {}. Licence: CC0. \
             Passage: 'kept'",
            "a".repeat(64)
        );
        for (body, target) in [
            // Another DOI than the row's own, no closing quote, a cut body.
            (marker.as_str(), "Section 3.2"),
            (marker.as_str(), "Page 3"),
            (marker.trim_end_matches('\''), "level_3"),
            ("a passage", "level_3"),
            ("a passage", "Page twelve"),
            ("a passage", "Page "),
            ("a passage", "Chapter 2"),
            ("a passage", ""),
            ("  ", "Full document"),
            (kept.as_str(), "level_3"),
        ] {
            assert!(
                matches!(classify(body, DOI, target), Shape::Other(_)),
                "{target:?}: {body}"
            );
        }
        assert!(matches!(
            classify(&marker, "10.5555/other", "level_3"),
            Shape::Other(_)
        ));
    }

    /// How many ids a run takes is part of the digest: no other split of the
    /// same bytes, between the ids taken and the rows to strip, has it too.
    #[test]
    fn the_digest_says_where_the_ids_taken_end() {
        let ids = [1, 2, 3].map(Uuid::from_u128);
        let mut fingerprint = [0; 32];
        fingerprint[..16].copy_from_slice(ids[1].as_bytes());
        fingerprint[16..].copy_from_slice(ids[2].as_bytes());
        let one_row = Census {
            confirmed: Confirmed::from([(ids[0], fingerprint)]),
            ..Census::default()
        };
        let taken = Census::default().digest(&[ids.to_vec()]);
        assert_ne!(one_row.digest(&[]), taken);
    }

    #[test]
    fn an_accepted_row_needs_an_id_a_hash_and_a_reason() {
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let (h, g) = ("ab".repeat(32), "0".repeat(64));
        let ok = parse_accepted(&format!(
            "# notes\n\n{a}\t{h}\ta note\n {b} \t {g} \t its own\twords \n"
        ));
        assert_eq!(
            ok.unwrap(),
            Accepted::from([
                (a, (h.clone(), "a note".to_string())),
                (b, (g, "its own\twords".to_string()))
            ])
        );
        for bad in [
            format!("{a}\n"),
            format!("{a}\ta note\n"),
            format!("{a}\t{h}\n"),
            format!("{a}\t{h}\t \n"),
            format!("{a}\t{}\ta note\n", &h[1..]),
            format!("{a}  {h}  a note\n"),
            format!("x\t{h}\ta note\n"),
            format!("{a}\t{h}\tone\n{a}\t{h}\ttwo\n"),
        ] {
            assert!(parse_accepted(&bad).is_err(), "{bad:?}");
        }
    }

    /// Under a placeholder DOI the new body names the asserting paper only to
    /// readers who may read both the paper and that it asserts the claim, and
    /// never the merged row.
    #[test]
    fn a_placeholder_rows_new_body_names_only_what_its_readers_may_read() {
        let (signer, group) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let key = AgentSigner::from_bytes(&[9; 32]).unwrap();
        let own = AgentKeys {
            bare: Some(key.public_key().to_vec()),
            ..AgentKeys::default()
        };
        let keys = SignerKeys {
            of: HashMap::from([(signer, own)]),
            ..SignerKeys::default()
        };
        let hash = ContentHasher::hash(b"a passage");
        let paper = |title: &str, licence: Option<&str>, visibility: &str, owner| {
            let (title, licence) = (Some(title.to_string()), licence.map(str::to_string));
            Paper::new(
                Uuid::new_v4(),
                "10.5555/work".to_string(),
                title,
                licence,
                visibility.to_string(),
                owner,
            )
        };
        let world = Uuid::nil();
        for (paper_at, edge_at, readable) in [
            (("public", world), ("public", world), true),
            (("public", world), ("group", group), false),
            (("group", group), ("public", world), false),
        ] {
            let row = EvidenceRow {
                id: Uuid::new_v4(),
                claim_id: Uuid::new_v4(),
                evidence_type: "reference".to_string(),
                raw_content: Some("a passage".to_string()),
                content_hash: hash.to_vec(),
                signature: Some(key.sign_entity(SignedEntity::Evidence, &hash).to_vec()),
                signer_id: Some(signer),
                created_at: Utc::now(),
                visibility: "public".to_string(),
                owner_group_id: world,
                doi: Some("unknown".to_string()),
                target: Some("Page 1".to_string()),
                has_vector: false,
                sealed: false,
            };
            let asserting = Asserter {
                paper: paper("The Work", Some("CC-BY-NC-4.0"), paper_at.0, paper_at.1),
                keyed: true,
                edge_visibility: edge_at.0.to_string(),
                edge_owner: edge_at.1,
            };
            let merged = paper("Merged", None, "public", world);
            let named = Named {
                bare: BTreeSet::from([signer]),
                ..Named::default()
            };
            let Verdict::Strip(s) = judge_row(row, &[merged], &[], &[asserting], &named, &keys)
            else {
                panic!("not stripped");
            };
            let (title, licence) = if readable {
                ("The Work", "licence: CC-BY-NC-4.0")
            } else {
                (NO_TITLE, "licence unknown")
            };
            assert!(
                s.body.starts_with(&format!("Source: {title} (DOI")),
                "{}",
                s.body
            );
            assert!(s.body.contains(&format!("({licence})")), "{}", s.body);
        }
    }

    #[test]
    fn a_key_file_is_read_only_when_private_and_never_echoed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("strip-key-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("key");
        let secret = hex::encode([7u8; 32]);
        let write = |text: &str, mode: u32| {
            let _ = std::fs::remove_file(&path);
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        write(&format!("{secret}\n"), 0o600);
        assert_eq!(
            read_key_file(&path).unwrap().public_key(),
            AgentSigner::from_bytes(&[7u8; 32]).unwrap().public_key()
        );
        let link = dir.join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(read_key_file(&link).is_err(), "a symlink");
        for (text, mode) in [(secret.clone(), 0o640), (format!("{secret}zz"), 0o600)] {
            write(&text, mode);
            let e = format!("{:#}", read_key_file(&path).map(drop).expect_err("refused"));
            assert!(!e.contains(&secret), "{e}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
