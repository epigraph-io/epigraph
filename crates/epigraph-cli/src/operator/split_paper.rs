//! `split-paper`: split a `papers` row keyed on a PLACEHOLDER document key
//! (a DOI-less ingest that collapsed several real works onto one row, the
//! issue #356 shape) into one paper per real work, moving each work's paper
//! edges onto its own row; and `reverse-split-paper`, its exact reversal from
//! the run's manifest (backlog 4ef74e83).
//!
//! # What a work is
//!
//! The merged row's theses carry no document-level property, so the split
//! goes by each THESIS SUBTREE:
//!
//! * the paper's claims are the targets of its in-force `paper -asserts->
//!   claim` edges;
//! * a thesis is one of those claims with no in-force `decomposes_to` parent
//!   among them; its subtree is every claim of the paper it reaches along
//!   in-force `decomposes_to` edges;
//! * a WORK is a set of theses, named by the operator in a works file
//!   (`--works`, one `<thesis id> TAB <work label> [TAB <title>]` per line;
//!   theses with one label are one work; a thesis the file does not name
//!   stays on the merged row).
//!
//! The dry run PROPOSES a works file (`--works-out`) from each thesis's
//! ingest provenance: the thesis's evidence `source_url` when it has one
//! (`url:<source_url>`), else the instant its row was written (`run:<created
//! at>`: one ingest walk writes a document's claims in one transaction, so
//! they share it). Theses with the same fingerprint are proposed as one work.
//! The proposal is a starting point the operator reviews and edits (titles
//! included); `--apply` takes only a works file.
//!
//! A claim reached from theses of two different works (an atom the documents
//! share), from a named and an unnamed thesis, or from no thesis at all (a
//! `decomposes_to` cycle) stays on the merged row and is counted.
//!
//! A work holding a claim NARROWER than the merged row (a claim some reader
//! of the merged row may not read: the merged row public and the claim not,
//! or the merged row a group's and the claim another group's) is counted per
//! work, and `--apply` refuses while any is: the new row, in the merged row's
//! tenancy, would carry a title typed for that claim's work to readers the
//! claim is hidden from.
//!
//! # What moves
//!
//! Each work gets a NEW `papers` row keyed on a synthetic `urn:epigraph:doc:`
//! key ([`work_key`]: deterministic from the merged row's id and the work
//! label, legible from its title alone), in the merged row's own tenancy, written by
//! [`PaperRepository::get_or_create_stored`]. The key is computable, so a row
//! already holding it may be anyone's: the run refuses, rather than re-point
//! a principal's assertions onto a row it did not create (a reversal deletes
//! the rows its run created, so a re-run after one creates them afresh). Then every in-force
//! `paper -asserts-> claim` edge and `paper -ingested_claim-> claim` record
//! of the merged row onto a claim of that work is RE-POINTED to the new row
//! (the same edge rows, `source_id` changed). The re-point declares
//! `epigraph.ingest_written_edge` for its one statement, as
//! `backfill-ingest-markers` does, so migration 198/208's guard keeps each
//! edge's ingest marker: the assertion is still the same principal's
//! assertion, of the right document now, and `query_paper` and a claim's
//! `ingesters` read it on the new row. A signed edge then reads "changed
//! since it was signed" (`content_matches: false`, the truthful report of an
//! administrative re-point) until the reversal moves it back.
//!
//! What does NOT move: the merged row's `agent -authored-> paper` edges (its
//! author list is the union of the works' authors, and nothing records which
//! author wrote which work), its retracted edges, and the claims'
//! `doi:<placeholder>` labels. The dry run counts the authorships; splitting
//! them is a separate, ruled act.
//!
//! # Run shape
//!
//! Maintenance DSN only. A dry run is READ-ONLY. `--apply` needs `--works`,
//! `--confirm-count` (the dry run's `to_move` under the same works file),
//! `--manifest-out` (a new file) and `--reason`, and refuses a merged row
//! whose key is not a placeholder. It runs in ONE transaction under
//! `lock_timeout` (a merged row holds a few thousand edges), holding the
//! advisory lock [`LOCK_NAME`]; the plan is recomputed inside it and must
//! still equal the confirmed count. The manifest (the new rows, and every
//! re-pointed edge) is `fsync`ed BEFORE the commit and gets a `committed`
//! line after it. One `security_events` row.
//!
//! # Reversal
//!
//! `reverse-split-paper --manifest <file>` re-points every recorded edge back
//! to the merged row, only while it still runs from the recorded new row to
//! the recorded claim with the recorded relationship (an edge moved or
//! re-keyed since is left alone and counted), under the same declaration.
//! Then each paper row the run CREATED is deleted, only while no edge names
//! it any more (a row something else uses since is kept and counted). A dry
//! reversal rolls back. A second reversal changes nothing.

use anyhow::{anyhow, bail, Context};
use chrono::{DateTime, SecondsFormat, Utc};
use epigraph_core::{TenancyDecl, Visibility};
use epigraph_db::repos::paper::is_placeholder_document_key;
use epigraph_db::{PaperRepository, INGEST_WRITTEN_SETTING};
use serde_json::{json, Value};
use sqlx::{Connection, PgConnection, Row};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// The manifest's `manifest` key.
pub const OPERATION: &str = "split-paper";
/// The manifest format version this build writes and reads.
pub const VERSION: i64 = 1;
/// `security_events.event_type` of an applied split.
pub const EVENT_APPLY: &str = "paper.split";
/// `security_events.event_type` of an applied reversal.
pub const EVENT_REVERSE: &str = "paper.split_reverse";
/// The session advisory lock an applied split or reversal holds throughout.
pub const LOCK_NAME: &str = "epigraph-operator:split-paper";
/// The paper edges that follow their claim to the work's row.
pub const MOVED_RELATIONSHIPS: [&str; 2] = ["asserts", "ingested_claim"];
/// The prefix every synthesized document key carries (the ingest's own).
pub const SYNTHETIC_KEY_PREFIX: &str = "urn:epigraph:doc:";

/// The synthetic document key of work `label` split out of `source`:
/// `urn:epigraph:doc:split-<slug>-<16 hex>`, the hex half a BLAKE3 of the
/// source row's id and the label (the identity), the slug a legible prefix
/// taken from the work's reviewed TITLE only, never from the label: a
/// proposed label carries a thesis's evidence `source_url`, which the new
/// row's key would otherwise publish in the merged row's tenancy.
#[must_use]
pub fn work_key(source: Uuid, label: &str, title: Option<&str>) -> String {
    let digest = blake3::hash(format!("split\u{1f}{source}\u{1f}{label}").as_bytes());
    let hex = digest.to_hex();
    let slug = slug(title.unwrap_or(""));
    if slug.is_empty() {
        format!("{SYNTHETIC_KEY_PREFIX}split-{}", &hex[..16])
    } else {
        format!("{SYNTHETIC_KEY_PREFIX}split-{slug}-{}", &hex[..16])
    }
}

/// Lower-case alphanumerics, other runs collapsed to `-`, at most 40 bytes.
fn slug(s: &str) -> String {
    let mut out = String::new();
    let mut dash = false;
    for ch in s.chars() {
        if out.len() >= 40 {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            if dash && !out.is_empty() {
                out.push('-');
            }
            dash = false;
            out.push(ch.to_ascii_lowercase());
        } else {
            dash = true;
        }
    }
    out
}

/// One work of a works file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Work {
    pub theses: BTreeSet<Uuid>,
    pub title: Option<String>,
}

/// A parsed works file: work label -> work.
pub type Works = BTreeMap<String, Work>;

/// Parse a works file (see the module doc). Blank lines and `#` comments
/// are skipped.
///
/// # Errors
/// A malformed line, a thesis named twice, or two different titles for one
/// work.
pub fn parse_works(text: &str) -> anyhow::Result<Works> {
    let mut works = Works::new();
    let mut seen = HashSet::new();
    for (n, line) in text.lines().enumerate() {
        let n = n + 1;
        let line = line.trim_end_matches(['\r', '\n']);
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let mut f = line.split('\t');
        let thesis: Uuid = f
            .next()
            .unwrap_or("")
            .trim()
            .parse()
            .with_context(|| format!("works line {n}: the first field is not a thesis id"))?;
        let label = f.next().unwrap_or("").trim();
        if label.is_empty() {
            bail!("works line {n}: no work label");
        }
        let title = f.next().map(str::trim).filter(|t| !t.is_empty());
        if f.next().is_some() {
            bail!("works line {n}: more than three tab-separated fields");
        }
        if !seen.insert(thesis) {
            bail!("works line {n}: thesis {thesis} is named twice");
        }
        let w = works.entry(label.to_string()).or_default();
        w.theses.insert(thesis);
        match (&w.title, title) {
            (Some(a), Some(b)) if a != b => {
                bail!("works line {n}: work {label:?} has two titles ({a:?}, {b:?})")
            }
            (None, Some(b)) => w.title = Some(b.to_string()),
            _ => {}
        }
    }
    Ok(works)
}

/// The run's options.
#[derive(Debug, Clone)]
pub struct Options {
    pub paper: Uuid,
    pub works: Option<PathBuf>,
    pub works_out: Option<PathBuf>,
    pub apply: bool,
    pub confirm_count: Option<u64>,
    pub manifest_out: Option<PathBuf>,
    pub reason: String,
    pub lock_timeout: String,
}

/// Refuse a bad option set before any connection.
///
/// # Errors
/// Under `--apply`: no `--works`, `--confirm-count`, `--manifest-out` or
/// `--reason`, or a manifest path that exists. A `--works-out` that exists.
pub fn validate(o: &Options) -> anyhow::Result<()> {
    if let Some(p) = &o.works_out {
        if p.exists() {
            bail!(
                "--works-out {} exists; it is never overwritten",
                p.display()
            );
        }
    }
    if o.apply {
        if o.works.is_none() {
            bail!("--apply needs --works <the reviewed works file>");
        }
        if o.confirm_count.is_none() {
            bail!("--apply needs --confirm-count <the dry run's to_move>");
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
    }
    Ok(())
}

/// The merged row.
#[derive(Debug, Clone)]
pub struct SourcePaper {
    pub id: Uuid,
    pub doi: String,
    pub visibility: String,
    pub owner_group_id: Uuid,
}

impl SourcePaper {
    fn decl(&self) -> anyhow::Result<TenancyDecl> {
        let visibility = Visibility::from_db_str(&self.visibility)
            .ok_or_else(|| anyhow!("paper visibility {:?} is not known", self.visibility))?;
        Ok(TenancyDecl::Declared {
            visibility,
            owner_group_id: self.owner_group_id,
        })
    }
}

/// One paper edge of the merged row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaperEdge {
    pub id: Uuid,
    pub claim: Uuid,
    pub relationship: String,
}

/// The decomposition the split reads, and a thesis's provenance.
#[derive(Debug, Clone, Default)]
pub struct Shape {
    pub source: Option<SourcePaper>,
    /// The paper's in-force `asserts` / `ingested_claim` edges.
    pub edges: Vec<PaperEdge>,
    /// Theses, in id order, each with its proposed work label.
    pub theses: BTreeMap<Uuid, String>,
    /// Claim -> the theses whose subtree reaches it.
    pub reached_by: HashMap<Uuid, BTreeSet<Uuid>>,
    /// The paper's asserted claims no thesis reaches (a cycle).
    pub unreached: BTreeSet<Uuid>,
    /// The merged row's in-force authorships (never moved).
    pub authorships: i64,
    /// The paper's asserted claims some reader of the merged row may not
    /// read (module doc).
    pub narrower: BTreeSet<Uuid>,
}

async fn read_shape(conn: &mut PgConnection, paper: Uuid) -> anyhow::Result<Shape> {
    let source: Option<(String, String, Uuid)> = sqlx::query_as(
        "SELECT doi, visibility::text, owner_group_id FROM public.papers WHERE id = $1",
    )
    .bind(paper)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((doi, visibility, owner_group_id)) = source else {
        bail!("no papers row {paper}");
    };
    let edges: Vec<PaperEdge> = sqlx::query(
        "SELECT e.id, e.target_id, e.relationship::text FROM public.edges e \
          WHERE e.source_type = 'paper' AND e.source_id = $1 AND e.target_type = 'claim' \
            AND e.relationship = ANY($2) \
            AND (e.valid_to IS NULL OR e.valid_to > now()) \
          ORDER BY e.id",
    )
    .bind(paper)
    .bind(MOVED_RELATIONSHIPS.map(str::to_string).to_vec())
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|r| PaperEdge {
        id: r.get(0),
        claim: r.get(1),
        relationship: r.get(2),
    })
    .collect();
    let asserted: Vec<Uuid> = edges
        .iter()
        .filter(|e| e.relationship == "asserts")
        .map(|e| e.claim)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let decomposes: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT e.source_id, e.target_id FROM public.edges e \
          WHERE e.source_type = 'claim' AND e.target_type = 'claim' \
            AND e.relationship = 'decomposes_to' \
            AND (e.valid_to IS NULL OR e.valid_to > now()) \
            AND e.source_id = ANY($1) AND e.target_id = ANY($1)",
    )
    .bind(&asserted)
    .fetch_all(&mut *conn)
    .await?;
    let mut children: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    let mut has_parent: HashSet<Uuid> = HashSet::new();
    for (p, c) in decomposes {
        children.entry(p).or_default().push(c);
        has_parent.insert(c);
    }
    let roots: Vec<Uuid> = asserted
        .iter()
        .copied()
        .filter(|c| !has_parent.contains(c))
        .collect();
    let mut reached_by: HashMap<Uuid, BTreeSet<Uuid>> = HashMap::new();
    for &root in &roots {
        let mut queue = VecDeque::from([root]);
        let mut seen = HashSet::from([root]);
        while let Some(c) = queue.pop_front() {
            reached_by.entry(c).or_default().insert(root);
            for &k in children.get(&c).map(Vec::as_slice).unwrap_or(&[]) {
                if seen.insert(k) {
                    queue.push_back(k);
                }
            }
        }
    }
    let unreached = asserted
        .iter()
        .copied()
        .filter(|c| !reached_by.contains_key(c))
        .collect();
    let provenance: Vec<(Uuid, DateTime<Utc>, Option<String>)> = sqlx::query_as(
        "SELECT c.id, c.created_at, \
                (SELECT min(btrim(ev.source_url)) FROM public.evidence ev \
                  WHERE ev.claim_id = c.id AND btrim(COALESCE(ev.source_url, '')) <> '') \
           FROM public.claims c WHERE c.id = ANY($1)",
    )
    .bind(&roots)
    .fetch_all(&mut *conn)
    .await?;
    let theses = provenance
        .into_iter()
        .map(|(id, at, url)| {
            let label = url.map_or_else(
                || format!("run:{}", at.to_rfc3339_opts(SecondsFormat::Micros, true)),
                |u| format!("url:{u}"),
            );
            (id, label)
        })
        .collect();
    let narrower: BTreeSet<Uuid> = sqlx::query_scalar::<_, Uuid>(
        "SELECT c.id FROM public.claims c \
          WHERE c.id = ANY($1) \
            AND NOT (c.visibility::text = 'public' \
                     OR ($2 = 'group' AND c.owner_group_id = $3))",
    )
    .bind(&asserted)
    .bind(&visibility)
    .bind(owner_group_id)
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .collect();
    let authorships: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.edges e \
          WHERE e.target_type = 'paper' AND e.target_id = $1 AND e.relationship = 'authored' \
            AND (e.valid_to IS NULL OR e.valid_to > now())",
    )
    .bind(paper)
    .fetch_one(&mut *conn)
    .await?;
    Ok(Shape {
        source: Some(SourcePaper {
            id: paper,
            doi,
            visibility,
            owner_group_id,
        }),
        edges,
        theses,
        reached_by,
        unreached,
        authorships,
        narrower,
    })
}

/// The works the dry run proposes: theses grouped by provenance label.
#[must_use]
pub fn proposed_works(shape: &Shape) -> Works {
    let mut works = Works::new();
    for (thesis, label) in &shape.theses {
        works
            .entry(label.clone())
            .or_default()
            .theses
            .insert(*thesis);
    }
    works
}

/// One work's share of the plan.
#[derive(Debug, Clone)]
pub struct WorkPlan {
    pub label: String,
    pub key: String,
    pub title: Option<String>,
    pub theses: BTreeSet<Uuid>,
    pub claims: BTreeSet<Uuid>,
    pub edges: Vec<PaperEdge>,
    /// Of `claims`, those narrower than the merged row.
    pub narrower: usize,
}

/// The split of one merged row under one works file.
#[derive(Debug, Clone, Default)]
pub struct Plan {
    pub works: Vec<WorkPlan>,
    /// Claims reached from theses of two works, or of a named and an unnamed
    /// thesis: they stay.
    pub shared: BTreeSet<Uuid>,
    /// Claims only unnamed theses reach: they stay.
    pub unassigned: BTreeSet<Uuid>,
    pub to_move: u64,
    /// Claims narrower than the merged row, over every work: `--apply`
    /// refuses while this is not 0.
    pub narrower: usize,
}

/// Assign every claim of the merged row to a work (see the module doc).
///
/// # Errors
/// The works file names a claim that is not a thesis of this paper.
pub fn plan(shape: &Shape, works: &Works) -> anyhow::Result<Plan> {
    let source = shape.source.as_ref().ok_or_else(|| anyhow!("no source"))?;
    let mut work_of: HashMap<Uuid, &str> = HashMap::new();
    for (label, w) in works {
        for t in &w.theses {
            if !shape.theses.contains_key(t) {
                bail!(
                    "the works file names {t}, which is not a thesis of paper {} (a claim it \
                     asserts with no decomposes_to parent among its claims); nothing was done",
                    source.id
                );
            }
            work_of.insert(*t, label.as_str());
        }
    }
    let mut out = Plan::default();
    let mut claims_of: BTreeMap<&str, BTreeSet<Uuid>> = BTreeMap::new();
    for (claim, roots) in &shape.reached_by {
        let labels: BTreeSet<Option<&str>> =
            roots.iter().map(|r| work_of.get(r).copied()).collect();
        match labels.iter().collect::<Vec<_>>().as_slice() {
            [Some(label)] => {
                claims_of.entry(*label).or_default().insert(*claim);
            }
            [None] => {
                out.unassigned.insert(*claim);
            }
            _ => {
                out.shared.insert(*claim);
            }
        }
    }
    for (label, w) in works {
        let claims = claims_of.remove(label.as_str()).unwrap_or_default();
        let edges: Vec<PaperEdge> = shape
            .edges
            .iter()
            .filter(|e| claims.contains(&e.claim))
            .cloned()
            .collect();
        out.to_move += edges.len() as u64;
        let narrower = claims.intersection(&shape.narrower).count();
        out.narrower += narrower;
        out.works.push(WorkPlan {
            label: label.clone(),
            key: work_key(source.id, label, w.title.as_deref()),
            title: w.title.clone(),
            theses: w.theses.clone(),
            claims,
            edges,
            narrower,
        });
    }
    Ok(out)
}

fn describe(shape: &Shape, plan: &Plan, out: &mut impl Write) -> anyhow::Result<()> {
    let source = shape.source.as_ref().ok_or_else(|| anyhow!("no source"))?;
    let asserted: BTreeSet<Uuid> = shape
        .edges
        .iter()
        .filter(|e| e.relationship == "asserts")
        .map(|e| e.claim)
        .collect();
    writeln!(
        out,
        "paper {}: key {:?} (placeholder: {}), {} asserted claim(s), {} thesis/theses, {} \
         in-force paper edge(s) of {}",
        source.id,
        source.doi,
        is_placeholder_document_key(&source.doi),
        asserted.len(),
        shape.theses.len(),
        shape.edges.len(),
        MOVED_RELATIONSHIPS.join("/"),
    )?;
    for w in &plan.works {
        let asserts = w
            .edges
            .iter()
            .filter(|e| e.relationship == "asserts")
            .count();
        writeln!(
            out,
            "work {:?}: key {}, title {:?}, theses [{}], {} claim(s) ({} narrower than the \
             merged row), {} edge(s) ({} asserts, {} ingested_claim)",
            w.label,
            w.key,
            w.title.as_deref().unwrap_or(""),
            w.theses
                .iter()
                .map(Uuid::to_string)
                .collect::<Vec<_>>()
                .join(","),
            w.claims.len(),
            w.narrower,
            w.edges.len(),
            asserts,
            w.edges.len() - asserts,
        )?;
    }
    writeln!(
        out,
        "stay on the merged row: {} shared claim(s) (reached from two works), {} claim(s) of \
         unnamed theses, {} unreached claim(s) (a decomposes_to cycle), {} authorship(s) \
         (never moved)",
        plan.shared.len(),
        plan.unassigned.len(),
        shape.unreached.len(),
        shape.authorships,
    )?;
    writeln!(
        out,
        "narrower than the merged row: {} claim(s) in the works{}",
        plan.narrower,
        if plan.narrower > 0 {
            " (--apply refuses: a work's new row would be readable by readers of those claims' \
             merged row who cannot read the claims)"
        } else {
            ""
        }
    )?;
    writeln!(out, "to_move: {} edge(s)", plan.to_move)?;
    Ok(())
}

fn write_works(path: &Path, shape: &Shape, works: &Works) -> anyhow::Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    writeln!(
        f,
        "# split-paper works file: <thesis id> TAB <work label> [TAB <title>]. Theses with one \
         label are one work; delete a line to keep that thesis on the merged row. Proposed \
         from each thesis's ingest provenance; review it, and give each work its title."
    )?;
    for (label, w) in works {
        for t in &w.theses {
            let n = shape.reached_by.values().filter(|r| r.contains(t)).count();
            writeln!(f, "# thesis {t}: {n} claim(s) in its subtree")?;
            writeln!(f, "{t}\t{label}\t{}", w.title.as_deref().unwrap_or(""))?;
        }
    }
    f.sync_all()?;
    Ok(())
}

async fn try_lock(conn: &mut PgConnection) -> anyhow::Result<()> {
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock(hashtextextended($1, 0))")
        .bind(LOCK_NAME)
        .fetch_one(&mut *conn)
        .await?;
    if !locked {
        bail!("refusing: another split-paper run holds `{LOCK_NAME}`; nothing was written");
    }
    Ok(())
}

async fn unlock(conn: &mut PgConnection) {
    let _ = sqlx::query("SELECT pg_advisory_unlock(hashtextextended($1, 0))")
        .bind(LOCK_NAME)
        .execute(&mut *conn)
        .await;
}

async fn declare(conn: &mut PgConnection, on: bool) -> anyhow::Result<()> {
    sqlx::query("SELECT pg_catalog.set_config($1, $2, true)")
        .bind(INGEST_WRITTEN_SETTING)
        .bind(if on { "on" } else { "" })
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Re-point the edges `ids` from paper `from` to paper `to`, keeping their
/// ingest markers (the declaration is set for this one statement only).
/// Returns the ids moved.
async fn repoint(
    conn: &mut PgConnection,
    ids: &[Uuid],
    from: Uuid,
    to: Uuid,
) -> anyhow::Result<Vec<Uuid>> {
    declare(conn, true).await?;
    let moved: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE public.edges SET source_id = $3 \
          WHERE id = ANY($1) AND source_type = 'paper' AND source_id = $2 \
         RETURNING id",
    )
    .bind(ids)
    .bind(from)
    .bind(to)
    .fetch_all(&mut *conn)
    .await?;
    declare(conn, false).await?;
    Ok(moved)
}

fn manifest_line(file: &mut File, v: &Value) -> anyhow::Result<()> {
    let mut s = serde_json::to_string(v)?;
    s.push('\n');
    file.write_all(s.as_bytes())?;
    Ok(())
}

/// What a run did.
#[derive(Debug, Default, Clone)]
pub struct Report {
    pub to_move: u64,
    pub moved: u64,
    pub papers_created: u64,
}

/// The dry run (and the works proposal), or the applied split.
///
/// # Errors
/// No such paper; a works file that does not parse or names a non-thesis;
/// under `--apply`, a key that is not a placeholder, the lock held, a
/// `--confirm-count` that is not the plan's, or a statement failing (the one
/// transaction rolls back).
pub async fn run(
    conn: &mut PgConnection,
    o: &Options,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<Report> {
    let given = match &o.works {
        Some(p) => Some(parse_works(
            &std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?,
        )?),
        None => None,
    };
    if !o.apply {
        let mut tx = conn.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await?;
        let shape = read_shape(&mut tx, o.paper).await?;
        tx.rollback().await?;
        let works = given.unwrap_or_else(|| proposed_works(&shape));
        let p = plan(&shape, &works)?;
        describe(&shape, &p, out)?;
        if let Some(path) = &o.works_out {
            write_works(path, &shape, &works)?;
            writeln!(out, "works file written to {}", path.display())?;
        }
        writeln!(
            out,
            "DRY RUN: read-only; nothing was written. --apply --works <reviewed file> \
             --confirm-count {} --manifest-out <new file> --reason <text> splits the paper.",
            p.to_move
        )?;
        return Ok(Report {
            to_move: p.to_move,
            ..Report::default()
        });
    }
    let works = given.ok_or_else(|| anyhow!("validated"))?;
    try_lock(conn).await?;
    let result = apply(conn, o, &works, session_user, out).await;
    unlock(conn).await;
    result
}

async fn apply(
    conn: &mut PgConnection,
    o: &Options,
    works: &Works,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<Report> {
    let mut tx = conn.begin().await?;
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(&o.lock_timeout)
        .execute(&mut *tx)
        .await?;
    let shape = read_shape(&mut tx, o.paper).await?;
    let source = shape.source.clone().ok_or_else(|| anyhow!("no source"))?;
    if !is_placeholder_document_key(&source.doi) {
        bail!(
            "refusing: paper {} is keyed on {:?}, which is not a placeholder document key; \
             split-paper splits only a placeholder-keyed merged row. Nothing was written",
            source.id,
            source.doi
        );
    }
    let p = plan(&shape, works)?;
    describe(&shape, &p, out)?;
    let confirm = o.confirm_count.ok_or_else(|| anyhow!("validated"))?;
    if confirm != p.to_move {
        bail!(
            "refusing --apply: --confirm-count {confirm} is not the plan's to_move {}; re-run \
             the dry run with the same works file. Nothing was written",
            p.to_move
        );
    }
    if p.narrower > 0 {
        bail!(
            "refusing --apply: {} claim(s) of the works are narrower than the merged row (a \
             reader of the merged row may not read them), and each work's new row takes the \
             merged row's tenancy; leave those theses out of the works file or have the split \
             of such a work ruled. Nothing was written",
            p.narrower
        );
    }
    let path = o
        .manifest_out
        .as_ref()
        .ok_or_else(|| anyhow!("validated"))?;
    sqlx::query(
        "INSERT INTO public.security_events (event_type, agent_id, success, details) \
         VALUES ($1, NULL, true, $2)",
    )
    .bind(EVENT_APPLY)
    .bind(json!({
        "reason": o.reason,
        "session_user": session_user,
        "source_paper": source.id,
        "works": p.works.iter().map(|w| &w.key).collect::<Vec<_>>(),
        "confirm_count": confirm,
        "manifest": path.display().to_string(),
    }))
    .execute(&mut *tx)
    .await?;
    let decl = source.decl()?;
    let mut report = Report {
        to_move: p.to_move,
        ..Report::default()
    };
    let mut lines = Vec::new();
    for w in &p.works {
        let planned = PaperRepository::planned(&mut *tx, &w.key, w.title.as_deref(), decl).await?;
        // The key is computable from the merged row's id and the label, so
        // a row already holding it may be someone else's: never re-point a
        // principal's assertions onto a row this run did not create.
        if planned.exists {
            bail!(
                "refusing: a paper row keyed {:?} (work {:?}) already exists, and this run \
                 re-points only onto rows it creates; reverse the run that made it, or name \
                 the work differently. Nothing was written",
                w.key,
                w.label
            );
        }
        let stored = PaperRepository::get_or_create_stored(
            &mut tx,
            &w.key,
            w.title.as_deref(),
            None,
            decl,
            Some(planned.id),
        )
        .await?;
        if stored.id != planned.id {
            bail!(
                "work {:?}: the new paper row was not the one planned (a concurrent writer \
                 created the key); rolled back, nothing was written",
                w.label
            );
        }
        report.papers_created += 1;
        lines.push(json!({
            "paper_id": stored.id,
            "key": w.key,
            "work": w.label,
            "created": true,
        }));
        let ids: Vec<Uuid> = w.edges.iter().map(|e| e.id).collect();
        let moved: HashSet<Uuid> = repoint(&mut tx, &ids, source.id, stored.id)
            .await?
            .into_iter()
            .collect();
        if moved.len() != ids.len() {
            bail!(
                "work {:?}: {} of {} edge(s) re-pointed; rolled back, nothing was written",
                w.label,
                moved.len(),
                ids.len()
            );
        }
        for e in &w.edges {
            lines.push(json!({
                "edge_id": e.id,
                "from": source.id,
                "to": stored.id,
                "claim_id": e.claim,
                "relationship": e.relationship,
            }));
        }
        report.moved += ids.len() as u64;
    }
    // Created only now, after every refusal above (a refused run leaves no
    // manifest, so a retry may name the same path), and durable BEFORE the
    // commit. A failure here drops `tx`, which rolls the split back.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("creating manifest {}", path.display()))?;
    manifest_line(
        &mut file,
        &json!({
            "manifest": OPERATION,
            "version": VERSION,
            "created_at": Utc::now().to_rfc3339(),
            "session_user": session_user,
            "reason": o.reason,
            "source_paper": source.id,
            "confirm_count": confirm,
        }),
    )?;
    for l in &lines {
        manifest_line(&mut file, l)?;
    }
    file.sync_all()?;
    tx.commit().await?;
    manifest_line(&mut file, &json!({ "committed": true }))?;
    file.sync_all()?;
    writeln!(
        out,
        "APPLIED: {} edge(s) re-pointed onto {} work paper(s) ({} new); manifest {}",
        report.moved,
        p.works.len(),
        report.papers_created,
        path.display()
    )?;
    Ok(report)
}

/// What a reversal did.
#[derive(Debug, Default, Clone, Copy)]
pub struct ReverseReport {
    pub recorded: u64,
    pub restored: u64,
    pub not_matched: u64,
    pub papers_deleted: u64,
    pub papers_kept: u64,
}

#[derive(Debug)]
struct EdgeLine {
    edge: Uuid,
    from: Uuid,
    to: Uuid,
    claim: Uuid,
    relationship: String,
}

fn read_manifest(path: &Path) -> anyhow::Result<(Vec<EdgeLine>, Vec<Uuid>)> {
    let file = File::open(path).with_context(|| format!("reading {}", path.display()))?;
    let mut lines = BufReader::new(file).lines();
    let header: Value = serde_json::from_str(
        &lines
            .next()
            .ok_or_else(|| anyhow!("{} is empty", path.display()))??,
    )?;
    if header.get("manifest").and_then(Value::as_str) != Some(OPERATION)
        || header.get("version").and_then(Value::as_i64) != Some(VERSION)
    {
        bail!(
            "{} is not a version {VERSION} {OPERATION} manifest; nothing was done",
            path.display()
        );
    }
    let (mut edges, mut created) = (Vec::new(), Vec::new());
    for line in lines {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(&line)?;
        let id = |k: &str| -> anyhow::Result<Uuid> {
            v.get(k)
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("manifest line without {k}: {line}"))?
                .parse()
                .with_context(|| format!("{k} in {line}"))
        };
        if v.get("committed").is_some() {
            continue;
        }
        if v.get("edge_id").is_some() {
            edges.push(EdgeLine {
                edge: id("edge_id")?,
                from: id("from")?,
                to: id("to")?,
                claim: id("claim_id")?,
                relationship: v
                    .get("relationship")
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("manifest line without relationship: {line}"))?
                    .to_string(),
            });
        } else if v.get("created").and_then(Value::as_bool) == Some(true) {
            created.push(id("paper_id")?);
        }
    }
    Ok((edges, created))
}

/// Undo a split from its manifest (see the module doc).
///
/// # Errors
/// The manifest cannot be read or is not this operation's; the lock is held;
/// a statement fails (the reversal's one transaction rolls back).
pub async fn reverse(
    conn: &mut PgConnection,
    manifest: &Path,
    apply: bool,
    lock_timeout: &str,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<ReverseReport> {
    let (edges, created) = read_manifest(manifest)?;
    if apply {
        try_lock(conn).await?;
    }
    let result = reverse_inner(
        conn,
        &edges,
        &created,
        manifest,
        apply,
        lock_timeout,
        session_user,
        out,
    )
    .await;
    if apply {
        unlock(conn).await;
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn reverse_inner(
    conn: &mut PgConnection,
    edges: &[EdgeLine],
    created: &[Uuid],
    manifest: &Path,
    apply: bool,
    lock_timeout: &str,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<ReverseReport> {
    let mut r = ReverseReport {
        recorded: edges.len() as u64,
        ..ReverseReport::default()
    };
    let mut tx = conn.begin().await?;
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(lock_timeout)
        .execute(&mut *tx)
        .await?;
    declare(&mut tx, true).await?;
    for l in edges {
        let n = sqlx::query(
            "UPDATE public.edges SET source_id = $2 \
              WHERE id = $1 AND source_type = 'paper' AND source_id = $3 \
                AND target_type = 'claim' AND target_id = $4 AND relationship = $5",
        )
        .bind(l.edge)
        .bind(l.from)
        .bind(l.to)
        .bind(l.claim)
        .bind(&l.relationship)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if n > 0 {
            r.restored += 1;
        } else {
            r.not_matched += 1;
        }
    }
    declare(&mut tx, false).await?;
    for &paper in created {
        let mut sp = tx.begin().await?;
        let deleted = sqlx::query(
            "DELETE FROM public.papers p WHERE p.id = $1 \
               AND NOT EXISTS (SELECT 1 FROM public.edges e \
                                WHERE e.source_id = p.id OR e.target_id = p.id)",
        )
        .bind(paper)
        .execute(&mut *sp)
        .await;
        match deleted {
            Ok(res) if res.rows_affected() > 0 => {
                sp.commit().await?;
                r.papers_deleted += 1;
            }
            Ok(_) => {
                sp.commit().await?;
                r.papers_kept += 1;
            }
            Err(sqlx::Error::Database(e)) if e.is_foreign_key_violation() => {
                // Something else references the row (a foreign key): kept.
                sp.rollback().await?;
                r.papers_kept += 1;
            }
            // Anything else (a permission refusal included) is not "still
            // referenced": the reversal stops and rolls back.
            Err(e) => return Err(e).with_context(|| format!("deleting work paper {paper}")),
        }
    }
    if apply {
        if r.restored > 0 || r.papers_deleted > 0 {
            sqlx::query(
                "INSERT INTO public.security_events (event_type, agent_id, success, details) \
                 VALUES ($1, NULL, true, $2)",
            )
            .bind(EVENT_REVERSE)
            .bind(json!({
                "manifest": manifest.display().to_string(),
                "session_user": session_user,
            }))
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
    } else {
        tx.rollback().await?;
    }
    writeln!(
        out,
        "{}: {} recorded edge(s); {} re-pointed back; {} moved or changed since (left alone); \
         {} work paper(s) deleted; {} kept (still referenced)",
        if apply {
            "REVERSED"
        } else {
            "DRY RUN (rolled back)"
        },
        r.recorded,
        r.restored,
        r.not_matched,
        r.papers_deleted,
        r.papers_kept
    )?;
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn work_keys_are_synthetic_deterministic_and_distinct() {
        let src = Uuid::from_u128(7);
        let a = work_key(src, "url:https://example.org/a", None);
        // The label (a proposed one carries a source URL) never shows.
        assert!(!a.contains("example"), "{a}");
        assert_eq!(a.len(), "urn:epigraph:doc:split-".len() + 16, "{a}");
        assert_eq!(a, work_key(src, "url:https://example.org/a", None));
        assert_ne!(a, work_key(src, "url:https://example.org/b", None));
        assert_ne!(
            a,
            work_key(Uuid::from_u128(8), "url:https://example.org/a", None)
        );
        assert!(!is_placeholder_document_key(&a));
        let titled = work_key(src, "url:https://example.org/a", Some("A Book, Vol. 2"));
        assert!(
            titled.starts_with("urn:epigraph:doc:split-a-book-vol-2-"),
            "{titled}"
        );
        assert!(!titled.contains("example"), "{titled}");
        assert!(
            titled.ends_with(&a[a.len() - 16..]),
            "the identity is the label's"
        );
    }

    #[test]
    fn a_works_file_groups_theses_and_refuses_ambiguity() {
        let (t1, t2, t3) = (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3));
        let w = parse_works(&format!(
            "# comment\n{t1}\tbook\tA Book\n{t2}\tbook\n\n{t3}\treport\tA Report\n"
        ))
        .unwrap();
        assert_eq!(w.len(), 2);
        assert_eq!(w["book"].theses, BTreeSet::from([t1, t2]));
        assert_eq!(w["book"].title.as_deref(), Some("A Book"));
        assert!(parse_works(&format!("{t1}\tbook\n{t1}\tother\n")).is_err());
        assert!(parse_works(&format!("{t1}\tbook\tA\n{t2}\tbook\tB\n")).is_err());
        assert!(parse_works(&format!("{t1}\t\n")).is_err());
        assert!(parse_works("not-a-uuid\tbook\n").is_err());
    }
}
