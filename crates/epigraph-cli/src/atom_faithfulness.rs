//! The sampled atom-faithfulness audit (backlog `8c0cae6f`): does each atom
//! the document extractor wrote actually follow from the paragraph it was
//! extracted from?
//!
//! Span verification (`locate_passage` in `epigraph-ingest`) checks only that
//! a PARAGRAPH's bytes occur in the source. The atoms under it are the
//! extractor's paraphrases, and nothing checked that they say what the
//! paragraph says. This audit samples atoms, asks the NLI cross-encoder
//! (`services/nli`, through [`NliClassifier`]) whether the paragraph entails
//! the atom, labels an atom no paragraph entails
//! [`ATOM_UNFAITHFUL_LABEL`], and reports the failure rate.
//!
//! # The population
//!
//! An atom is SAMPLED when it is a current document-ingest atom
//! (`properties.level = 3` and a `properties.source_type` in
//! [`DOCUMENT_SOURCE_TYPES`]), is not sealed (`claim_encryption` holds no row
//! for it: a sealed row's `content` is a sentinel, not text), and is the
//! target of an in-force `decomposes_to` edge from a current level-2 claim
//! (a paragraph) that was WRITTEN within the window. Sampling by the edge,
//! not the atom's `created_at`, is what makes a re-ingest count: a public atom
//! converges by content hash, so a second document that extracts the same
//! sentence adds an edge, not a claim.
//!
//! The sample is the `sample` atoms with the smallest `md5(id || seed)`: a
//! uniform draw that the same seed reproduces (the binary's default seed is
//! the UTC date, so a re-run on the same day audits the same atoms).
//!
//! # The verdict is derived only from what the label's readers can see
//!
//! The audit reads as the maintenance bypass viewer; the label it writes is
//! read by every reader of the atom. So, as in `atomicity_sweep`, an atom is
//! judged only against its AUDIENCE paragraphs: current, unsealed level-2
//! parents through an in-force `decomposes_to` edge, where edge and paragraph
//! are both visible to every reader of the atom (public, or owned by the
//! atom's own group alone). A public atom whose only paragraph is
//! group-private is SKIPPED, neither labelled nor counted in the rate: a
//! verdict built from the private paragraph would tell every reader something
//! about text they may not read.
//!
//! # The verdict
//!
//! Each audience paragraph is the premise and the atom the hypothesis. The
//! atom is FAITHFUL when at least one pair's dominant label
//! ([`mapping::dominant`]) is entailment: an atom shared by several documents
//! is a faithful reading if any of them says it. Otherwise, when any pair
//! errored, the atom is ERRORED (the failed pair might have entailed it), and
//! is neither labelled nor counted. Otherwise it is UNFAITHFUL: CONTRADICTED
//! when some pair's dominant label is contradiction, else UNSUPPORTED
//! (neutral-dominant on every pair). The report keeps the two apart, because
//! a neutral verdict is also what a paraphrase the model cannot follow, or a
//! paragraph past the service's input cut-off, produces.
//!
//! The failure rate is `unfaithful / judged` with
//! `judged = faithful + unfaithful`; it is `None` when nothing was judged.
//!
//! # Writes
//!
//! Dry run unless `apply`. With `apply`, an unfaithful atom without the label
//! gains it, a faithful atom carrying it loses it (a stale label from an
//! earlier run), and nothing else changes: labels go through
//! `ClaimRepository::update_labels_conn`, the label chokepoint, in one
//! transaction, and no other column is touched.
//!
//! A SKIPPED atom carrying the label loses it too. It has no audience
//! paragraph now, so whatever verdict the label records was derived from a
//! paragraph its readers cannot see (a group atom labelled while private and
//! publicized since, its paragraphs still private), or one that is no longer
//! current or has been sealed. Removing it discloses nothing: an atom no run
//! can judge carries no label. This corrects the label only when the atom is
//! sampled again, which takes a new paragraph edge inside the window; an
//! atom publicized with no new edge keeps a stale label until then.
//!
//! An ERRORED atom keeps whatever it had: the failure may be transient and
//! the failed pair may have entailed it.

use std::time::Duration;

use epigraph_db::visibility::Viewer;
use epigraph_db::ClaimRepository;
use epigraph_ingest::document::DOCUMENT_SOURCE_TYPES;
use serde::Serialize;
use sqlx::PgPool;
use uuid::Uuid;

use crate::enrichment::nli_client::mapping::{self, NliLabel};
use crate::enrichment::nli_client::{NliClassifier, NliError, NliScores};

/// The label an atom gains when no audience paragraph entails it.
pub const ATOM_UNFAITHFUL_LABEL: &str = "atom-unfaithful";

/// The `--sample` default: atoms judged per run.
pub const DEFAULT_SAMPLE: i64 = 200;

/// The most atoms one run may sample.
pub const MAX_SAMPLE: i64 = 10_000;

/// What one atom was judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Some audience paragraph entails the atom.
    Faithful,
    /// No paragraph entails it, and at least one contradicts it.
    Contradicted,
    /// No paragraph entails or contradicts it (neutral on every pair).
    Unsupported,
    /// No paragraph entails it and at least one NLI call failed: no verdict.
    Errored,
    /// The atom has no audience paragraph: no verdict.
    Skipped,
}

impl Verdict {
    /// Whether this verdict counts as a faithfulness failure.
    #[must_use]
    pub fn is_unfaithful(self) -> bool {
        matches!(self, Self::Contradicted | Self::Unsupported)
    }
}

/// Judge one atom from the NLI result of each of its audience paragraphs
/// (see the module's "The verdict"). An empty slice is [`Verdict::Skipped`].
#[must_use]
pub fn verdict(pairs: &[Result<NliScores, NliError>]) -> Verdict {
    if pairs.is_empty() {
        return Verdict::Skipped;
    }
    let labels: Vec<NliLabel> = pairs.iter().flatten().map(mapping::dominant).collect();
    if labels.contains(&NliLabel::Entailment) {
        Verdict::Faithful
    } else if labels.len() < pairs.len() {
        Verdict::Errored
    } else if labels.contains(&NliLabel::Contradiction) {
        Verdict::Contradicted
    } else {
        Verdict::Unsupported
    }
}

/// One run's settings.
#[derive(Debug, Clone)]
pub struct AuditConfig {
    /// Sample atoms whose paragraph edge was written within this window.
    pub window: Duration,
    /// Most atoms sampled (clamped to `1..=MAX_SAMPLE`).
    pub sample: i64,
    /// The draw's seed: the same seed over the same graph samples the same atoms.
    pub seed: String,
    /// Write the labels. Without it nothing is written.
    pub apply: bool,
}

/// One judged (or unjudged) atom.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AtomResult {
    pub atom_id: Uuid,
    pub verdict: Verdict,
    /// Audience paragraphs the atom was judged against.
    pub paragraphs: usize,
}

/// What one run found and (with `apply`) changed. Serialized as the
/// binary's `--json` report.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct AuditReport {
    pub applied: bool,
    pub window_secs: u64,
    pub seed: String,
    /// Atoms drawn (at most `sample`).
    pub sampled: usize,
    /// `faithful + unfaithful`: the failure rate's denominator.
    pub judged: usize,
    pub faithful: usize,
    /// `contradicted + unsupported`.
    pub unfaithful: usize,
    pub contradicted: usize,
    pub unsupported: usize,
    /// Atoms with a failed NLI call and no entailing pair.
    pub errored: usize,
    /// Atoms with no audience paragraph.
    pub skipped: usize,
    /// NLI calls made.
    pub nli_calls: usize,
    /// NLI calls that failed.
    pub nli_errors: usize,
    /// `unfaithful / judged`; `None` when nothing was judged.
    pub failure_rate: Option<f64>,
    /// Unfaithful atoms that lacked the label: labelled by this run, or would
    /// be on a dry run.
    pub labelled: Vec<Uuid>,
    /// Faithful or skipped atoms that carried the label: unlabelled by this
    /// run, or would be on a dry run (see the module's "Writes").
    pub unlabelled: Vec<Uuid>,
    /// Every sampled atom's verdict, in draw order.
    pub atoms: Vec<AtomResult>,
}

struct SampledAtom {
    id: Uuid,
    content: String,
    labels: Vec<String>,
}

/// Draw the sample (see the module's "The population").
async fn sample_atoms(
    pool: &PgPool,
    viewer: &Viewer,
    cfg: &AuditConfig,
) -> Result<Vec<SampledAtom>, sqlx::Error> {
    let source_types: Vec<String> = DOCUMENT_SOURCE_TYPES
        .iter()
        .map(|s| s.to_string())
        .collect();
    let sql = viewer.splice(
        r#"
        SELECT a.id, a.content, a.labels
          FROM claims a
         WHERE COALESCE(a.is_current, true) = true
           AND a.properties ->> 'level' = '3'
           AND a.properties ->> 'source_type' = ANY($3::text[])
           AND NOT EXISTS (SELECT 1 FROM claim_encryption ce WHERE ce.claim_id = a.id)
           AND EXISTS (
                 SELECT 1 FROM edges e
                   JOIN claims p ON p.id = e.source_id
                  WHERE e.target_id = a.id
                    AND e.relationship = 'decomposes_to'
                    AND e.source_type = 'claim'
                    AND e.target_type = 'claim'
                    AND e.created_at >= now() - make_interval(secs => $1)
                    AND (e.valid_to IS NULL OR e.valid_to > now())
                    AND COALESCE(p.is_current, true) = true
                    AND p.properties ->> 'level' = '2'
                    /* {EDGE_VISIBILITY:e} */
                    /* {VISIBILITY:p} */)
           /* {VISIBILITY:a} */
         ORDER BY md5(a.id::text || $4), a.id
         LIMIT $2
        "#,
        5,
    );
    let mut q = sqlx::query_as::<_, (Uuid, String, Vec<String>)>(&sql)
        .bind(cfg.window.as_secs_f64())
        .bind(cfg.sample.clamp(1, MAX_SAMPLE))
        .bind(&source_types)
        .bind(&cfg.seed);
    if let Some(g) = viewer.group_bind() {
        q = q.bind(g);
    }
    Ok(q.fetch_all(pool)
        .await?
        .into_iter()
        .map(|(id, content, labels)| SampledAtom {
            id,
            content,
            labels,
        })
        .collect())
}

/// The audience paragraphs of `atoms` (see the module's "The verdict is
/// derived only from what the label's readers can see"), as
/// `(atom_id, paragraph content)` in `(atom_id, paragraph_id)` order.
async fn audience_paragraphs(
    pool: &PgPool,
    viewer: &Viewer,
    atoms: &[Uuid],
) -> Result<Vec<(Uuid, String)>, sqlx::Error> {
    if atoms.is_empty() {
        return Ok(vec![]);
    }
    let sql = viewer.splice(
        r#"
        SELECT DISTINCT a.id, p.id, p.content
          FROM unnest($1::uuid[]) AS want(id)
          JOIN claims a ON a.id = want.id
          JOIN edges e ON e.target_id = a.id
                      AND e.relationship = 'decomposes_to'
                      AND e.source_type = 'claim'
                      AND e.target_type = 'claim'
                      AND (e.valid_to IS NULL OR e.valid_to > now())
          JOIN claims p ON p.id = e.source_id
         WHERE COALESCE(p.is_current, true) = true
           AND p.properties ->> 'level' = '2'
           AND NOT EXISTS (SELECT 1 FROM claim_encryption ce WHERE ce.claim_id = p.id)
           -- AUDIENCE: only what every reader of the atom can see.
           AND (e.visibility = 'public'
                OR (a.visibility <> 'public'
                    AND e.owner_group_id = a.owner_group_id
                    AND (e.co_owner_group_id IS NULL
                         OR e.co_owner_group_id = a.owner_group_id)))
           AND (p.visibility = 'public'
                OR (a.visibility <> 'public'
                    AND p.owner_group_id = a.owner_group_id))
           /* {VISIBILITY:a} */
           /* {EDGE_VISIBILITY:e} */
           /* {VISIBILITY:p} */
         ORDER BY a.id, p.id
        "#,
        2,
    );
    let mut q = sqlx::query_as::<_, (Uuid, Uuid, String)>(&sql).bind(atoms);
    if let Some(g) = viewer.group_bind() {
        q = q.bind(g);
    }
    Ok(q.fetch_all(pool)
        .await?
        .into_iter()
        .map(|(atom, _paragraph, content)| (atom, content))
        .collect())
}

/// Run the audit on `pool` as `viewer` (the maintenance bypass viewer in the
/// binary), judging with `nli`.
///
/// # Errors
/// A database failure. NLI failures are counted, not returned.
pub async fn audit(
    pool: &PgPool,
    viewer: &Viewer,
    nli: &dyn NliClassifier,
    cfg: &AuditConfig,
) -> anyhow::Result<AuditReport> {
    let mut report = AuditReport {
        applied: cfg.apply,
        window_secs: cfg.window.as_secs(),
        seed: cfg.seed.clone(),
        ..AuditReport::default()
    };
    let atoms = sample_atoms(pool, viewer, cfg).await?;
    report.sampled = atoms.len();
    let ids: Vec<Uuid> = atoms.iter().map(|a| a.id).collect();
    let paragraphs = audience_paragraphs(pool, viewer, &ids).await?;

    for atom in &atoms {
        let mut pairs = Vec::new();
        for (_, premise) in paragraphs.iter().filter(|(id, _)| *id == atom.id) {
            let r = nli.classify(premise, &atom.content).await;
            report.nli_calls += 1;
            if let Err(e) = &r {
                report.nli_errors += 1;
                tracing::warn!(atom = %atom.id, error = %e, "NLI call failed");
            }
            pairs.push(r);
        }
        let v = verdict(&pairs);
        let labelled = atom.labels.iter().any(|l| l == ATOM_UNFAITHFUL_LABEL);
        match v {
            Verdict::Faithful => {
                report.faithful += 1;
                if labelled {
                    report.unlabelled.push(atom.id);
                }
            }
            Verdict::Contradicted | Verdict::Unsupported => {
                report.unfaithful += 1;
                if v == Verdict::Contradicted {
                    report.contradicted += 1;
                } else {
                    report.unsupported += 1;
                }
                if !labelled {
                    report.labelled.push(atom.id);
                }
            }
            Verdict::Errored => report.errored += 1,
            Verdict::Skipped => {
                report.skipped += 1;
                if labelled {
                    report.unlabelled.push(atom.id);
                }
            }
        }
        report.atoms.push(AtomResult {
            atom_id: atom.id,
            verdict: v,
            paragraphs: pairs.len(),
        });
    }
    report.judged = report.faithful + report.unfaithful;
    report.failure_rate =
        (report.judged > 0).then_some(report.unfaithful as f64 / report.judged as f64);

    if cfg.apply && !(report.labelled.is_empty() && report.unlabelled.is_empty()) {
        let label = vec![ATOM_UNFAITHFUL_LABEL.to_string()];
        let none: Vec<String> = Vec::new();
        let mut tx = pool.begin().await?;
        for &id in &report.labelled {
            ClaimRepository::update_labels_conn(&mut tx, id, &label, &none).await?;
        }
        for &id in &report.unlabelled {
            ClaimRepository::update_labels_conn(&mut tx, id, &none, &label).await?;
        }
        tx.commit().await?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(e: f64, n: f64, c: f64) -> Result<NliScores, NliError> {
        Ok(NliScores {
            entailment: e,
            neutral: n,
            contradiction: c,
        })
    }

    fn err() -> Result<NliScores, NliError> {
        Err(NliError::RequestFailed("HTTP 503".into()))
    }

    #[test]
    fn one_entailing_paragraph_makes_the_atom_faithful() {
        assert_eq!(
            verdict(&[s(0.1, 0.8, 0.1), s(0.7, 0.2, 0.1)]),
            Verdict::Faithful
        );
        // An entailing pair outweighs an error: the verdict is already known.
        assert_eq!(verdict(&[err(), s(0.9, 0.05, 0.05)]), Verdict::Faithful);
    }

    #[test]
    fn neutral_is_unsupported_and_contradiction_is_contradicted() {
        assert_eq!(verdict(&[s(0.2, 0.7, 0.1)]), Verdict::Unsupported);
        assert_eq!(
            verdict(&[s(0.2, 0.7, 0.1), s(0.1, 0.1, 0.8)]),
            Verdict::Contradicted
        );
        // An entailment tie resolves to the safer label: not faithful.
        assert_eq!(verdict(&[s(0.4, 0.4, 0.2)]), Verdict::Unsupported);
        assert!(Verdict::Unsupported.is_unfaithful());
        assert!(Verdict::Contradicted.is_unfaithful());
    }

    #[test]
    fn an_error_without_entailment_is_no_verdict() {
        assert_eq!(verdict(&[err()]), Verdict::Errored);
        assert_eq!(verdict(&[s(0.1, 0.1, 0.8), err()]), Verdict::Errored);
        assert!(!Verdict::Errored.is_unfaithful());
    }

    #[test]
    fn no_paragraph_is_skipped() {
        assert_eq!(verdict(&[]), Verdict::Skipped);
        assert!(!Verdict::Skipped.is_unfaithful());
    }
}
