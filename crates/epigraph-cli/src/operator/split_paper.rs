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
//! # `--work-visibility narrowest` (backlog 4ab3dd6b)
//!
//! Instead of the merged row's tenancy, each work's row takes the narrowest
//! one its claims need ([`derive_tenancy`]), so whoever reads the row reads
//! every claim of the work:
//!
//! * no claim of the work is private: the merged row's own tenancy (never
//!   wider);
//! * every private claim is one group's, and the merged row is public or
//!   that group's: that group's;
//! * the private claims (with the merged row, when it is a group's) name two
//!   groups: a paper row has ONE owner group and no co-owner, so no row fits.
//!   The work is named, its private claims stay counted as narrower, and
//!   `--apply` refuses until its theses leave the works file.
//!
//! The moved edges follow: `edges_tenancy` re-derives a re-pointed edge from
//! its two ends, so the edge of a PUBLIC claim onto a narrowed row becomes
//! that group's too, and the claim stops showing a public paper link. The dry
//! run counts those edges. The claims' own tenancy never changes.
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
//! `--confirm-tenancy` (the dry run's digest of each work's title and who may
//! read its new row: [`tenancy_digest`]), `--manifest-out` (a new file) and
//! `--reason`, and refuses a merged row whose key is not a placeholder. It runs in ONE transaction under
//! `lock_timeout` (a merged row holds a few thousand edges), holding the
//! advisory lock [`LOCK_NAME`]; the plan is recomputed inside it and must
//! still equal the confirmed count and digest, so a claim made public, or
//! narrowed, since the dry run is refused rather than titled for readers nobody
//! approved. The manifest (the new rows, and every
//! re-pointed edge) is `fsync`ed BEFORE the commit and gets a `committed`
//! line after it. One `security_events` row. The merged row and its asserted
//! claims are locked against a tenancy change until the commit, so a claim
//! narrowed meanwhile cannot end up under a wider row.
//!
//! # Reversal
//!
//! `reverse-split-paper --manifest <file>` re-points every recorded edge back
//! to the merged row, only while it still runs from the recorded new row to
//! the recorded claim with the recorded relationship (an edge moved or
//! re-keyed since is left alone and counted), under the same declaration.
//! The re-point alone does not undo a narrowed edge: `edges_tenancy` never
//! widens a group edge between two public ends. So the manifest records each
//! edge's tenancy before and after the split, and the reversal puts the
//! recorded one back where both ends are public and the edge still has the
//! tenancy the split left it; any other edge keeps what the trigger derives,
//! and an edge left narrower than recorded is counted.
//! The claims and papers those ends are stay locked against a tenancy change
//! from before the first re-point until the commit, so an end narrowed
//! meanwhile is either seen by the reversal or narrows the restored edge.
//! Then each paper row the run CREATED is deleted, only while no edge names
//! it any more (a row something else uses since is kept and counted). A dry
//! reversal rolls back. A second reversal changes nothing.

use anyhow::{anyhow, bail, Context};
use chrono::{DateTime, SecondsFormat, Utc};
use epigraph_core::{TenancyDecl, Visibility, WORLD_GROUP};
use epigraph_db::repos::paper::is_placeholder_document_key;
use epigraph_db::{PaperRepository, INGEST_WRITTEN_SETTING};
use serde_json::{json, Value};
use sqlx::{Connection, PgConnection, Row};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// The manifest's `manifest` key.
pub const OPERATION: &str = "split-paper";
/// The manifest format version this build writes: 2 records each edge's
/// tenancy (a build that reads only 1 refuses it rather than leave edges
/// narrowed).
pub const VERSION: i64 = 2;
/// The manifest format versions a reversal reads. Version 1 splits always gave
/// the new rows the merged row's tenancy, so there is no edge tenancy to put
/// back.
pub const READS_VERSIONS: [i64; 2] = [1, VERSION];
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

/// Which tenancy a work's new row takes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum WorkVisibility {
    /// The merged row's. `--apply` refuses a work holding a claim narrower
    /// than it.
    #[default]
    Merged,
    /// The narrowest the work's claims need, never wider than the merged row.
    Narrowest,
}

impl WorkVisibility {
    fn as_str(self) -> &'static str {
        match self {
            Self::Merged => "merged",
            Self::Narrowest => "narrowest",
        }
    }
}

/// The run's options.
#[derive(Debug, Clone)]
pub struct Options {
    pub work_visibility: WorkVisibility,
    pub paper: Uuid,
    pub works: Option<PathBuf>,
    pub works_out: Option<PathBuf>,
    pub apply: bool,
    pub confirm_count: Option<u64>,
    pub confirm_tenancy: Option<String>,
    pub manifest_out: Option<PathBuf>,
    pub reason: String,
    pub lock_timeout: String,
}

/// Refuse a bad option set before any connection.
///
/// # Errors
/// Under `--apply`: no `--works`, `--confirm-count`, `--confirm-tenancy`,
/// `--manifest-out` or `--reason`, or a manifest path that exists. A
/// `--works-out` that exists.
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
        if o.confirm_tenancy.is_none() {
            bail!("--apply needs --confirm-tenancy <the digest the dry run printed>");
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

/// A row's `(visibility, owner_group_id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tenancy {
    pub visibility: String,
    pub owner_group_id: Uuid,
}

impl Tenancy {
    fn is_public(&self) -> bool {
        self.visibility == "public"
    }

    /// Whether every reader of a row under `row` may read one under `self`.
    fn covers(&self, row: &Self) -> bool {
        self.is_public() || (!row.is_public() && self.owner_group_id == row.owner_group_id)
    }

    fn describe(&self) -> String {
        if self.is_public() {
            "public".to_string()
        } else {
            format!("group {}", self.owner_group_id)
        }
    }

    fn decl(&self) -> anyhow::Result<TenancyDecl> {
        let visibility = Visibility::from_db_str(&self.visibility)
            .ok_or_else(|| anyhow!("paper visibility {:?} is not known", self.visibility))?;
        Ok(TenancyDecl::Declared {
            visibility,
            owner_group_id: self.owner_group_id,
        })
    }
}

/// The merged row.
#[derive(Debug, Clone)]
pub struct SourcePaper {
    pub id: Uuid,
    pub doi: String,
    pub tenancy: Tenancy,
}

/// The tenancy of a work's row under [`WorkVisibility::Narrowest`]: the
/// narrowest its `claims` need, never wider than the merged row's. `None`
/// when no single owner group's row fits (two groups, or a private claim with
/// no real owner group, which `papers_group_needs_real_group` refuses).
#[must_use]
pub fn derive_tenancy<'a>(
    merged: &Tenancy,
    claims: impl IntoIterator<Item = &'a Tenancy>,
) -> Option<Tenancy> {
    let groups: BTreeSet<Uuid> = claims
        .into_iter()
        .filter(|t| !t.is_public())
        .map(|t| t.owner_group_id)
        .chain((!merged.is_public()).then_some(merged.owner_group_id))
        .collect();
    let mut groups = groups.into_iter();
    match (groups.next(), groups.next()) {
        (None, _) => Some(merged.clone()),
        (Some(g), None) if ![WORLD_GROUP, super::SEED].contains(&g) => Some(Tenancy {
            visibility: "group".to_string(),
            owner_group_id: g,
        }),
        _ => None,
    }
}

/// An edge's tenancy tuple.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, sqlx::FromRow)]
pub struct EdgeTenancy {
    pub visibility: String,
    pub owner_group_id: Uuid,
    pub co_owner_group_id: Option<Uuid>,
}

/// One paper edge of the merged row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaperEdge {
    pub id: Uuid,
    pub claim: Uuid,
    pub relationship: String,
    pub tenancy: EdgeTenancy,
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
    /// Each asserted claim's tenancy.
    pub claim_tenancy: HashMap<Uuid, Tenancy>,
}

/// The merged row's in-force `asserts` / `ingested_claim` edges, in id order.
async fn read_edges(conn: &mut PgConnection, paper: Uuid) -> anyhow::Result<Vec<PaperEdge>> {
    Ok(sqlx::query(
        "SELECT e.id, e.target_id, e.relationship::text, e.visibility::text, \
                e.owner_group_id, e.co_owner_group_id FROM public.edges e \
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
        tenancy: EdgeTenancy {
            visibility: r.get(3),
            owner_group_id: r.get(4),
            co_owner_group_id: r.get(5),
        },
    })
    .collect())
}

/// Read the merged row's decomposition. With `lock`, the merged row and its
/// asserted claims are locked `FOR SHARE`, so their tenancy cannot change
/// before the transaction ends.
async fn read_shape(conn: &mut PgConnection, paper: Uuid, lock: bool) -> anyhow::Result<Shape> {
    let asserted_by = |edges: &[PaperEdge]| -> Vec<Uuid> {
        edges
            .iter()
            .filter(|e| e.relationship == "asserts")
            .map(|e| e.claim)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    };
    let mut edges = read_edges(conn, paper).await?;
    let asserted = asserted_by(&edges);
    if lock {
        // Claims before the paper, as the reversal and the acts that widen a
        // claim take them; the other way round the two can deadlock.
        for (sql, ids) in [
            (
                "SELECT 1 FROM public.claims WHERE id = ANY($1) ORDER BY id FOR SHARE",
                asserted.clone(),
            ),
            (
                "SELECT 1 FROM public.papers WHERE id = ANY($1) ORDER BY id FOR SHARE",
                vec![paper],
            ),
        ] {
            sqlx::query(sql).bind(ids).execute(&mut *conn).await?;
        }
        // The claims are found through the edges, so an act on a claim may
        // have changed its edges while this waited for the claim: read them
        // again for the tenancy the manifest records. Different EDGES are
        // another plan than the one these locks cover.
        let which = |edges: &[PaperEdge]| -> Vec<(Uuid, Uuid, String)> {
            edges
                .iter()
                .map(|e| (e.id, e.claim, e.relationship.clone()))
                .collect()
        };
        let now = read_edges(conn, paper).await?;
        if which(&now) != which(&edges) {
            bail!("the merged row's edges changed while the run waited; re-run the dry run");
        }
        edges = now;
    }
    let source: Option<(String, String, Uuid)> = sqlx::query_as(
        "SELECT doi, visibility::text, owner_group_id FROM public.papers WHERE id = $1",
    )
    .bind(paper)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((doi, visibility, owner_group_id)) = source else {
        bail!("no papers row {paper}");
    };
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
    let claim_tenancy: HashMap<Uuid, Tenancy> = sqlx::query_as::<_, (Uuid, String, Uuid)>(
        "SELECT c.id, c.visibility::text, c.owner_group_id FROM public.claims c \
              WHERE c.id = ANY($1)",
    )
    .bind(&asserted)
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|(id, visibility, owner_group_id)| {
        (
            id,
            Tenancy {
                visibility,
                owner_group_id,
            },
        )
    })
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
            tenancy: Tenancy {
                visibility,
                owner_group_id,
            },
        }),
        edges,
        theses,
        reached_by,
        unreached,
        authorships,
        claim_tenancy,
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
    /// The new row's tenancy; `None` when no one row fits the work's claims
    /// ([`derive_tenancy`]).
    pub tenancy: Option<Tenancy>,
    /// Of `claims`, those narrower than the merged row.
    pub narrower_than_merged: usize,
    /// Of `claims`, those narrower than the work's own new row (every private
    /// claim, when no row fits).
    pub narrower: usize,
    /// Of `edges`, the public ones the re-point makes the new row's group's.
    pub edges_narrowed: usize,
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
    /// Claims narrower than their work's new row, over every work: `--apply`
    /// refuses while this is not 0. Under [`WorkVisibility::Merged`] that row
    /// has the merged row's tenancy.
    pub narrower: usize,
    /// Claims narrower than the merged row, over every work.
    pub narrower_than_merged: usize,
}

/// Assign every claim of the merged row to a work (see the module doc).
///
/// # Errors
/// The works file names a claim that is not a thesis of this paper.
pub fn plan(shape: &Shape, works: &Works, mode: WorkVisibility) -> anyhow::Result<Plan> {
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
        let tenancies: Vec<&Tenancy> = claims
            .iter()
            .map(|c| {
                shape
                    .claim_tenancy
                    .get(c)
                    .ok_or_else(|| anyhow!("claim {c} has no readable row"))
            })
            .collect::<anyhow::Result<_>>()?;
        let uncovered = |row: &Tenancy| tenancies.iter().filter(|t| !t.covers(row)).count();
        let tenancy = match mode {
            WorkVisibility::Merged => Some(source.tenancy.clone()),
            WorkVisibility::Narrowest => derive_tenancy(&source.tenancy, tenancies.iter().copied()),
        };
        let narrower_than_merged = uncovered(&source.tenancy);
        let narrower = match &tenancy {
            Some(row) => uncovered(row),
            None => tenancies.iter().filter(|t| !t.is_public()).count(),
        };
        let edges_narrowed = match &tenancy {
            Some(row) if !row.is_public() => edges
                .iter()
                .filter(|e| e.tenancy.visibility == "public")
                .count(),
            _ => 0,
        };
        out.narrower += narrower;
        out.narrower_than_merged += narrower_than_merged;
        out.works.push(WorkPlan {
            label: label.clone(),
            key: work_key(source.id, label, w.title.as_deref()),
            title: w.title.clone(),
            theses: w.theses.clone(),
            claims,
            edges,
            tenancy,
            narrower_than_merged,
            narrower,
            edges_narrowed,
        });
    }
    Ok(out)
}

/// What `--confirm-tenancy` repeats back: a digest of each work's label, title
/// and key, and of its new row's tenancy.
#[must_use]
pub fn tenancy_digest(plan: &Plan) -> String {
    let mut h = blake3::Hasher::new();
    for w in &plan.works {
        let row = w
            .tenancy
            .as_ref()
            .map_or_else(|| "none fits".to_string(), Tenancy::describe);
        for field in [
            w.label.as_str(),
            w.title.as_deref().unwrap_or(""),
            w.key.as_str(),
            row.as_str(),
        ] {
            h.update(field.as_bytes());
            h.update(b"\x1f");
        }
        // Which work each thesis goes to: a row's claims follow its theses.
        for thesis in &w.theses {
            h.update(thesis.as_bytes());
        }
        h.update(b"\x1e");
    }
    h.finalize().to_hex()[..16].to_string()
}

fn describe(
    shape: &Shape,
    plan: &Plan,
    mode: WorkVisibility,
    out: &mut impl Write,
) -> anyhow::Result<()> {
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
            w.narrower_than_merged,
            w.edges.len(),
            asserts,
            w.edges.len() - asserts,
        )?;
        if mode == WorkVisibility::Merged {
            if let Some(t) = &w.tenancy {
                writeln!(out, "  new row: {} (the merged row's)", t.describe())?;
            }
        } else {
            match &w.tenancy {
                Some(t) => writeln!(
                    out,
                    "  new row: {}; {} public edge(s) become that group's",
                    t.describe(),
                    w.edges_narrowed,
                )?,
                None => writeln!(
                    out,
                    "  new row: NONE FITS; its private claims (with the merged row) have more \
                     than one owner group, or no real one, and a paper row has one: leave its \
                     theses out of the works file",
                )?,
            }
        }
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
    match mode {
        WorkVisibility::Merged => writeln!(
            out,
            "narrower than the merged row: {} claim(s) in the works{}",
            plan.narrower,
            if plan.narrower > 0 {
                " (--apply refuses: a work's new row would be readable by readers of those \
                 claims' merged row who cannot read the claims)"
            } else {
                ""
            }
        )?,
        // The same opening, so one check of a dry run reads both modes: the
        // count that blocks `--apply`.
        WorkVisibility::Narrowest => writeln!(
            out,
            "narrower than the merged row: {} claim(s) in the works not covered by their \
             work's own row{} (--work-visibility narrowest; {} narrower claim(s) in all)",
            plan.narrower,
            if plan.narrower > 0 {
                "; --apply refuses"
            } else {
                ""
            },
            plan.narrower_than_merged,
        )?,
    }
    writeln!(out, "to_move: {} edge(s)", plan.to_move)?;
    Ok(())
}

fn write_works(path: &Path, shape: &Shape, works: &Works) -> anyhow::Result<()> {
    let mut f =
        super::create_private(path).with_context(|| format!("creating {}", path.display()))?;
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

/// Lock, `FOR SHARE` until the transaction ends, every row whose tenancy the
/// reversal derives an edge from: the recorded claims, the papers the edges
/// run from and go back to, and the papers the run created. A recorded edge
/// has no other end: the reversal re-points only `paper -> claim` edges.
///
/// A lock on the edge alone does not order a reversal against a narrowing of
/// an end: the narrowing writes no edge that already carries its group, and
/// does not see an edge that has yet to be pointed at its paper.
///
/// Claims before papers, and both before the edges. A narrowing locks its
/// node and then that node's edges; a widening act locks its claims, their
/// edges, then the papers asserting them. Papers first would let the reversal
/// hold a paper such an act waits for while waiting for that act's claim.
/// `--apply` takes the asserted claims and then the merged paper, in the same
/// order (`read_shape`). Statements after this one read what a transaction
/// waited for has committed (READ COMMITTED).
async fn lock_ends(
    conn: &mut PgConnection,
    edges: &[EdgeLine],
    created: &[Uuid],
) -> anyhow::Result<()> {
    let claims: BTreeSet<Uuid> = edges.iter().map(|l| l.claim).collect();
    let papers: BTreeSet<Uuid> = edges
        .iter()
        .flat_map(|l| [l.from, l.to])
        .chain(created.iter().copied())
        .collect();
    for (sql, ids) in [
        (
            "SELECT 1 FROM public.claims WHERE id = ANY($1) ORDER BY id FOR SHARE",
            claims,
        ),
        (
            "SELECT 1 FROM public.papers WHERE id = ANY($1) ORDER BY id FOR SHARE",
            papers,
        ),
    ] {
        sqlx::query(sql)
            .bind(ids.into_iter().collect::<Vec<_>>())
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

/// The tenancy each of the edges `ids` has now.
async fn edge_tenancies(
    conn: &mut PgConnection,
    ids: &[Uuid],
) -> anyhow::Result<HashMap<Uuid, EdgeTenancy>> {
    Ok(sqlx::query_as::<_, (Uuid, String, Uuid, Option<Uuid>)>(
        "SELECT id, visibility::text, owner_group_id, co_owner_group_id \
           FROM public.edges WHERE id = ANY($1)",
    )
    .bind(ids)
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|(id, visibility, owner_group_id, co_owner_group_id)| {
        (
            id,
            EdgeTenancy {
                visibility,
                owner_group_id,
                co_owner_group_id,
            },
        )
    })
    .collect())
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
/// `--confirm-count` or `--confirm-tenancy` that is not the plan's, or a
/// statement failing (the one transaction rolls back).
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
        let shape = read_shape(&mut tx, o.paper, false).await?;
        let requires_title = PaperRepository::requires_title(&mut tx).await?;
        tx.rollback().await?;
        let works = given.unwrap_or_else(|| proposed_works(&shape));
        let p = plan(&shape, &works, o.work_visibility)?;
        describe(&shape, &p, o.work_visibility, out)?;
        if requires_title {
            for w in p.works.iter().filter(|w| w.title.is_none()) {
                writeln!(
                    out,
                    "work {:?} has no title, and this database's `papers` requires one: --apply \
                     refuses until the works file gives it",
                    w.label
                )?;
            }
        }
        if let Some(path) = &o.works_out {
            write_works(path, &shape, &works)?;
            writeln!(out, "works file written to {}", path.display())?;
        }
        writeln!(
            out,
            "DRY RUN: read-only; nothing was written. --apply --works <reviewed file> \
             --confirm-count {} --confirm-tenancy {} --manifest-out <new file> --reason <text> \
             splits the paper.",
            p.to_move,
            tenancy_digest(&p)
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
    // Each read after the locks must see what the locks waited for.
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(&o.lock_timeout)
        .execute(&mut *tx)
        .await?;
    let shape = read_shape(&mut tx, o.paper, true).await?;
    let source = shape.source.clone().ok_or_else(|| anyhow!("no source"))?;
    if !is_placeholder_document_key(&source.doi) {
        bail!(
            "refusing: paper {} is keyed on {:?}, which is not a placeholder document key; \
             split-paper splits only a placeholder-keyed merged row. Nothing was written",
            source.id,
            source.doi
        );
    }
    let p = plan(&shape, works, o.work_visibility)?;
    describe(&shape, &p, o.work_visibility, out)?;
    let confirm = o.confirm_count.ok_or_else(|| anyhow!("validated"))?;
    if confirm != p.to_move {
        bail!(
            "refusing --apply: --confirm-count {confirm} is not the plan's to_move {}; re-run \
             the dry run with the same works file. Nothing was written",
            p.to_move
        );
    }
    if p.narrower > 0 && o.work_visibility == WorkVisibility::Narrowest {
        let unfit: Vec<&str> = p
            .works
            .iter()
            .filter(|w| w.tenancy.is_none())
            .map(|w| w.label.as_str())
            .collect();
        bail!(
            "refusing --apply: no one owner group's row fits work(s) {unfit:?} ({} private \
             claim(s)); leave their theses out of the works file. Nothing was written",
            p.narrower
        );
    }
    if p.narrower > 0 {
        bail!(
            "refusing --apply: {} claim(s) of the works are narrower than the merged row (a \
             reader of the merged row may not read them), and each work's new row takes the \
             merged row's tenancy; leave those theses out of the works file, or give each \
             work's row the narrowest tenancy its claims need (--work-visibility narrowest). \
             Nothing was written",
            p.narrower
        );
    }
    if o.confirm_tenancy.as_deref() != Some(tenancy_digest(&p).as_str()) {
        bail!(
            "refusing --apply: --confirm-tenancy is not the digest of the rows above: the \
             readers of a work's new row, or its title, are not those of the dry run. Re-run \
             the dry run and review them. Nothing was written"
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
        "work_visibility": o.work_visibility.as_str(),
        // A narrowed work's key without its title: the audit row is not the
        // group's.
        "works": p
            .works
            .iter()
            .map(|w| if w.tenancy.as_ref() == Some(&source.tenancy) {
                w.key.clone()
            } else {
                work_key(source.id, &w.label, None)
            })
            .collect::<Vec<_>>(),
        "confirm_count": confirm,
        "manifest": path.display().to_string(),
    }))
    .execute(&mut *tx)
    .await?;
    let mut report = Report {
        to_move: p.to_move,
        ..Report::default()
    };
    let mut lines = Vec::new();
    for w in &p.works {
        let tenancy = w
            .tenancy
            .as_ref()
            .ok_or_else(|| anyhow!("work {:?} has no row tenancy", w.label))?;
        let decl = tenancy.decl()?;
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
        .await
        .map_err(|e| {
            if PaperRepository::is_missing_title(&e) {
                anyhow!(
                    "refusing --apply: work {:?} has no title, and this database's `papers` \
                     requires one; give every work its title in the works file and re-run the \
                     dry run. Rolled back, nothing was written",
                    w.label
                )
            } else {
                e.into()
            }
        })?;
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
            "visibility": tenancy.visibility,
            "owner_group_id": tenancy.owner_group_id,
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
        let after = edge_tenancies(&mut tx, &ids).await?;
        for e in &w.edges {
            lines.push(json!({
                "edge_id": e.id,
                "from": source.id,
                "to": stored.id,
                "claim_id": e.claim,
                "relationship": e.relationship,
                "tenancy": e.tenancy,
                "split_tenancy": after
                    .get(&e.id)
                    .ok_or_else(|| anyhow!("edge {} vanished", e.id))?,
            }));
        }
        report.moved += ids.len() as u64;
    }
    // Created only now, after every refusal above (a refused run leaves no
    // manifest, so a retry may name the same path), and durable BEFORE the
    // commit. A failure here drops `tx`, which rolls the split back.
    let mut file = super::create_private(path)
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
            "work_visibility": o.work_visibility.as_str(),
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
    /// Edges moved back whose tenancy is not the recorded one (changed since
    /// the split, or an end is private now).
    pub tenancy_not_restored: u64,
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
    /// Before and after the split; `None` in a version 1 manifest.
    tenancy: Option<(EdgeTenancy, EdgeTenancy)>,
}

fn read_manifest(path: &Path) -> anyhow::Result<(Vec<EdgeLine>, Vec<Uuid>)> {
    let file = File::open(path).with_context(|| format!("reading {}", path.display()))?;
    let mut lines = BufReader::new(file).lines();
    let header: Value = serde_json::from_str(
        &lines
            .next()
            .ok_or_else(|| anyhow!("{} is empty", path.display()))??,
    )?;
    let version = header.get("version").and_then(Value::as_i64);
    if header.get("manifest").and_then(Value::as_str) != Some(OPERATION)
        || !version.is_some_and(|v| READS_VERSIONS.contains(&v))
    {
        bail!(
            "{} is not a version {READS_VERSIONS:?} {OPERATION} manifest; nothing was done",
            path.display()
        );
    }
    let records_tenancy = version != Some(1);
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
            let tenancy = |k: &str| -> anyhow::Result<EdgeTenancy> {
                serde_json::from_value(v.get(k).cloned().unwrap_or(Value::Null))
                    .with_context(|| format!("{k} in {line}"))
            };
            edges.push(EdgeLine {
                tenancy: if records_tenancy {
                    Some((tenancy("tenancy")?, tenancy("split_tenancy")?))
                } else {
                    None
                },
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
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(lock_timeout)
        .execute(&mut *tx)
        .await?;
    lock_ends(&mut tx, edges, created).await?;
    let ids: Vec<Uuid> = edges.iter().map(|l| l.edge).collect();
    sqlx::query("SELECT 1 FROM public.edges WHERE id = ANY($1) ORDER BY id FOR UPDATE")
        .bind(&ids)
        .execute(&mut *tx)
        .await?;
    let found = edge_tenancies(&mut tx, &ids).await?;
    let mut moved_back: Vec<&EdgeLine> = Vec::new();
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
            moved_back.push(l);
        } else {
            r.not_matched += 1;
        }
    }
    declare(&mut tx, false).await?;
    // A second statement: `edges_tenancy` fires on an endpoint change only,
    // and its no-widening arm has kept a narrowed edge narrow. Both ends must
    // be public, so this never shows an edge of a claim made private since.
    for l in &moved_back {
        let Some((before, after)) = &l.tenancy else {
            continue;
        };
        if before != after && found.get(&l.edge) == Some(after) {
            sqlx::query(
                "UPDATE public.edges e \
                    SET visibility = $2, owner_group_id = $3, co_owner_group_id = $4 \
                  WHERE e.id = $1 \
                    AND (SELECT n.v FROM public.epigraph_node_tenancy(e.source_id, \
                                                                      e.source_type) n) = 'public' \
                    AND (SELECT n.v FROM public.epigraph_node_tenancy(e.target_id, \
                                                                      e.target_type) n) = 'public'",
            )
            .bind(l.edge)
            .bind(&before.visibility)
            .bind(before.owner_group_id)
            .bind(before.co_owner_group_id)
            .execute(&mut *tx)
            .await?;
        }
    }
    let now = edge_tenancies(&mut tx, &ids).await?;
    r.tenancy_not_restored = moved_back
        .iter()
        .filter(|l| {
            l.tenancy
                .as_ref()
                .is_some_and(|(before, _)| now.get(&l.edge) != Some(before))
        })
        .count() as u64;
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
         {} work paper(s) deleted; {} kept (still referenced); {} edge(s) moved back whose \
         tenancy is not the recorded one",
        if apply {
            "REVERSED"
        } else {
            "DRY RUN (rolled back)"
        },
        r.recorded,
        r.restored,
        r.not_matched,
        r.papers_deleted,
        r.papers_kept,
        r.tenancy_not_restored
    )?;
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_work_row_is_never_wider_than_its_claims_or_the_merged_row() {
        let public = Tenancy {
            visibility: "public".into(),
            owner_group_id: WORLD_GROUP,
        };
        let of = |n: u128| Tenancy {
            visibility: "group".into(),
            owner_group_id: Uuid::from_u128(n),
        };
        let (g, h) = (of(7), of(8));
        // (merged row, claims, the row they need)
        let cases: Vec<(&Tenancy, Vec<&Tenancy>, Option<&Tenancy>)> = vec![
            (&public, vec![&public, &public], Some(&public)),
            (&public, vec![&public, &g, &g], Some(&g)),
            (&g, vec![&public], Some(&g)),
            (&g, vec![&g, &public], Some(&g)),
            (&g, vec![&h], None),
            (&public, vec![&g, &h], None),
        ];
        for (merged, claims, want) in cases {
            let got = derive_tenancy(merged, claims.iter().copied());
            assert_eq!(got.as_ref(), want, "{merged:?} {claims:?}");
            if let Some(row) = got {
                assert!(claims.iter().all(|c| c.covers(&row)) && merged.covers(&row));
            }
        }
        // `papers_group_needs_real_group`: no row, rather than a failed INSERT.
        for unreal in [WORLD_GROUP, crate::operator::SEED] {
            let c = Tenancy {
                visibility: "group".into(),
                owner_group_id: unreal,
            };
            assert_eq!(derive_tenancy(&public, [&c]), None);
        }
    }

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
