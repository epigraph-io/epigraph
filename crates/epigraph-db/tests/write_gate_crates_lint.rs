//! **The scoped-write register for the crates outside the repo layer.**
//!
//! `write_gate_lint.rs` reads `src/repos/` and `viewer_route_table_lint.rs`
//! reads the API's routes. This file reads the crates that issue SQL of their
//! own against tenancy-scoped tables: the ingest executor, the embeddings
//! crate, the engine and the command-line tools (backlog 47576915).
//!
//! [`SCOPED_WRITES`] is the exact set of their scoped writes, keyed on crate,
//! file and function, each row listing every statement in that function and
//! one line on what decides which rows it may touch. A new function, a second
//! statement in a listed function, and a row whose statement is gone all fail.
//!
//! # What counts
//!
//! `UPDATE`, `DELETE FROM`, `INSERT INTO`, `MERGE INTO` and `TRUNCATE` of a
//! table in [`SCOPED_TABLES`], in any string literal outside test-only code.
//! `INSERT` is here although `write_gate_lint.rs` leaves it out: that lint
//! asks whether a predicate was spliced, which an `INSERT` has no place for;
//! this one asks who admitted the write, which an `INSERT` can answer. A table
//! named by a placeholder (`UPDATE {table}`) counts under the placeholder,
//! because the text cannot say it is not a scoped one, and so does a literal
//! that ends before the table's name (`<built>`). The verb is matched in any
//! case; a placeholder only after an upper-case verb. An `UPDATE` counts when
//! `SET` follows or could (see [`sets_columns`]), so an error message that names
//! the statement does not.
//!
//! # What this cannot see
//!
//! A statement assembled from separate literals in another order than verb
//! first, or with its `SET` in a placeholder after an alias, a scoped write inside a SQL function the statement calls, and a
//! write through `epigraph-db`'s repo layer, which `write_gate_lint.rs`
//! registers. The register does not prove a reason true; it makes each new
//! write a reviewed line. Text only: no database.

mod rust_source;
mod source_files;

use rust_source::{is_ident, line_of, repo_root, rs_files, Source, END};
use std::collections::BTreeMap;

/// The crates read here.
const CRATES: &[&str] = &[
    "epigraph-cli",
    "epigraph-embeddings",
    "epigraph-engine",
    "epigraph-ingest-executor",
];

/// Every table that carries `owner_group_id`, as
/// `tenancy_migration_shape.rs` lists them. That test compares its list with
/// the migrated catalog, and [`the_scoped_tables_are_the_catalog_checked_ones`]
/// compares this one with that, so a newly scoped table fails here until it is
/// added.
const SCOPED_TABLES: &[&str] = &[
    "analyses",
    "atlas_map_levels",
    "atlas_map_runs",
    "behavioral_executions",
    "challenges",
    "claim_cluster_membership",
    "claim_clusters",
    "claim_embeddings",
    "claim_frames",
    "claim_neighborhood_membership",
    "claim_resolutions",
    "claim_signature_revocations",
    "claim_versions",
    "claims",
    "communities",
    "contexts",
    "ds_bayesian_divergence",
    "ds_combined_beliefs",
    "edges",
    "entity_mentions",
    "evidence",
    "evidence_embeddings",
    "experiment_entity_mentions",
    "experiment_results",
    "experiment_triples",
    "experiments",
    "frames",
    "mass_functions",
    "papers",
    "perspectives",
    "provenance_log",
    "readable_set_epochs",
    "reasoning_traces",
    "recall_events",
    "triples",
    "workflow_outcome_reports",
    "workflows",
];

/// One function's scoped writes.
struct Row {
    krate: &'static str,
    /// Relative to the crate's `src/`.
    file: &'static str,
    /// The function, or `const NAME` for a statement held in a constant.
    item: &'static str,
    /// Every statement, sorted; a repeated one is listed again.
    writes: &'static [&'static str],
    /// What decides which rows the write may touch.
    why: &'static str,
}

const fn row(
    krate: &'static str,
    file: &'static str,
    item: &'static str,
    writes: &'static [&'static str],
    why: &'static str,
) -> Row {
    Row {
        krate,
        file,
        item,
        writes,
        why,
    }
}

/// The register. A row is a statement a reviewer has read, not a permission.
///
/// "Maintenance connection" is `epigraph_cli::MaintenancePool`, which refuses a
/// login that is not a maintenance one. "Operator connection" is
/// `operator/mod.rs::connect`, which takes only the operator's own database
/// address and makes the same check.
const SCOPED_WRITES: &[Row] = &[
    row(
        "epigraph-cli",
        "backfill_factors.rs",
        "delete_edge_rows",
        &["DELETE mass_functions"],
        "maintenance connection; one edge's own factor rows for one claim, retracted rows kept",
    ),
    row(
        "epigraph-cli",
        "backfill_factors.rs",
        "rewire_one",
        &["UPDATE mass_functions", "UPDATE mass_functions"],
        "maintenance connection; the row just rebuilt for one edge takes back its prior tenancy and first-stored time",
    ),
    row(
        "epigraph-cli",
        "belief_cache.rs",
        "restore_scoped",
        &["UPDATE ds_combined_beliefs"],
        "maintenance connection; a snapshot's rows by id, only while each holds the value the run wrote",
    ),
    row(
        "epigraph-cli",
        "belief_cache.rs",
        "restore_wave_with",
        &["UPDATE claims"],
        "maintenance connection; rows of a recorded wave that still hold the value the wave wrote",
    ),
    row(
        "epigraph-cli",
        "beta_replay.rs",
        "reverse",
        &["UPDATE claims"],
        "maintenance connection; ids from the run's own record, compare-and-swapped on what it wrote",
    ),
    row(
        "epigraph-cli",
        "beta_replay.rs",
        "run",
        &["UPDATE claims"],
        "maintenance connection; claims still on their prior, by the ids the plan selected",
    ),
    row(
        "epigraph-cli",
        "bin/dekg.rs",
        "handle_migrate",
        &["INSERT edges", "INSERT edges", "INSERT edges", "INSERT frames"],
        "maintenance connection; rows built from the migration's own perspectives and frames, existing rows left alone",
    ),
    row(
        "epigraph-cli",
        "bin/protocol_gen.rs",
        "run",
        &["UPDATE experiments"],
        "a transaction stamped with the named agent, whose write to the hypothesis was admitted; a set protocol kept unless overwriting was asked for",
    ),
    row(
        "epigraph-cli",
        "bin/tenancy_backfill.rs",
        "backfill_agent_keyed",
        &["UPDATE {table}"],
        "maintenance connection; a locked batch of one agent-keyed table, owner mapped from the row's agent",
    ),
    row(
        "epigraph-cli",
        "bin/tenancy_backfill.rs",
        "claims_batch_update_sql",
        &["UPDATE claims"],
        "maintenance connection; a locked batch of claims, owner mapped from the claim's author",
    ),
    row(
        "epigraph-cli",
        "bin/tenancy_backfill.rs",
        "registry_edge_remeet",
        &["UPDATE edges"],
        "maintenance connection; edges set to the meet of their endpoints, declared holds left alone",
    ),
    row(
        "epigraph-cli",
        "bin/tenancy_backfill.rs",
        "settle_world_edges_with_private_endpoints",
        &["UPDATE edges"],
        "maintenance connection; edges set to the meet of their two endpoints",
    ),
    row(
        "epigraph-cli",
        "bin/tenancy_backfill.rs",
        "verify",
        &["UPDATE edges"],
        "not a statement this tool runs: the remedy printed when the check fails",
    ),
    row(
        "epigraph-cli",
        "bridge/candidates.rs",
        "build_candidate_table",
        &["INSERT {table_name}"],
        "maintenance connection; fills the run's own candidate table, not a scoped table",
    ),
    row(
        "epigraph-cli",
        "cross_source_recent.rs",
        "sweep_seeds",
        &["UPDATE claims"],
        "maintenance connection; only the last-scanned time, on the seeds this sweep just scanned",
    ),
    row(
        "epigraph-cli",
        "dekg_frames.rs",
        "assign_claims_to_frame",
        &["INSERT claim_frames"],
        "maintenance connection; links the listed claims to one frame, existing links left alone",
    ),
    row(
        "epigraph-cli",
        "edge_rewire.rs",
        "restore_edge_rows_batched",
        &["UPDATE mass_functions"],
        "maintenance connection; recorded rows that still hold what the rewire wrote, retracted rows kept",
    ),
    row(
        "epigraph-cli",
        "k10_retro.rs",
        "const RESTORE_ROW_SQL",
        &["INSERT mass_functions"],
        "maintenance connection; puts back one recorded row, only when its id and its slot are free",
    ),
    row(
        "epigraph-cli",
        "matching_client.rs",
        "read_candidates",
        &["INSERT {table}"],
        "fills a temporary table of the pairs being checked, not a scoped table",
    ),
    row(
        "epigraph-cli",
        "missing_factors_undo.rs",
        "put_back",
        &[
            "DELETE claim_frames",
            "DELETE mass_functions",
            "UPDATE claim_frames",
        ],
        "maintenance connection; rows of the run's own undo record, each only while it equals what the run wrote",
    ),
    row(
        "epigraph-cli",
        "missing_factors_undo.rs",
        "put_beliefs_back",
        &["UPDATE claims"],
        "maintenance connection; open_world_mass of the claims in the run's own undo record, each only while it is what the run wrote",
    ),
    row(
        "epigraph-cli",
        "operator/backfill_markers.rs",
        "reverse",
        &["DELETE edges", "UPDATE edges"],
        "operator connection; record edges and markers this verb wrote, by the ids in its manifest",
    ),
    row(
        "epigraph-cli",
        "operator/backfill_markers.rs",
        "run",
        &["UPDATE edges"],
        "operator connection; ingest-written edges the plan selected, a marker added and nothing else",
    ),
    row(
        "epigraph-cli",
        "operator/evidence_edges.rs",
        "reverse_locked",
        &["DELETE edges"],
        "operator connection; edges of the run's manifest that still match it and that nothing uses",
    ),
    row(
        "epigraph-cli",
        "operator/evidence_strip.rs",
        "batch_from",
        &["DELETE evidence_embeddings", "UPDATE evidence"],
        "operator connection; passages of the plan, locked by id, with the embeddings made from them",
    ),
    row(
        "epigraph-cli",
        "operator/hide.rs",
        "apply_in",
        &["UPDATE evidence"],
        "operator connection; public evidence of the claims in the plan, moved to the named group",
    ),
    row(
        "epigraph-cli",
        "operator/legacy_dedup_residue.rs",
        "reverse_locked",
        &["UPDATE claims"],
        "operator connection; one manifest claim at a time, compared with what the run left",
    ),
    row(
        "epigraph-cli",
        "operator/merge_papers.rs",
        "close",
        &["UPDATE edges"],
        "operator connection; one edge by id that is still open",
    ),
    row(
        "epigraph-cli",
        "operator/merge_papers.rs",
        "repoint",
        &["UPDATE edges", "UPDATE edges"],
        "operator connection; one edge by id, only while it still points at the paper being merged",
    ),
    row(
        "epigraph-cli",
        "operator/merge_papers.rs",
        "reverse_inner",
        &["UPDATE edges", "UPDATE papers"],
        "operator connection; manifest rows that still hold what the merge wrote",
    ),
    row(
        "epigraph-cli",
        "operator/regroup.rs",
        "reverse_batch",
        &["UPDATE claims"],
        "operator connection; manifest claims that are still private to the group the run gave them",
    ),
    row(
        "epigraph-cli",
        "operator/regroup.rs",
        "run_batch",
        &["UPDATE claims"],
        "operator connection; the batch's claims that are still private to the source group",
    ),
    row(
        "epigraph-cli",
        "operator/reown.rs",
        "run_batch",
        &["UPDATE claims"],
        "operator connection; the batch's locked claims, eligible by the plan's own rules",
    ),
    row(
        "epigraph-cli",
        "operator/reown_workflows.rs",
        "reverse_tx",
        &["UPDATE claims", "UPDATE edges", "UPDATE workflows"],
        "operator connection; manifest rows checked against what the run wrote, under lock",
    ),
    row(
        "epigraph-cli",
        "operator/reown_workflows.rs",
        "run_batch",
        &["UPDATE claims", "UPDATE edges", "UPDATE workflows"],
        "operator connection; rows of the plan that still have the owner and visibility it read",
    ),
    row(
        "epigraph-cli",
        "operator/restrict.rs",
        "reverse_batch",
        &["UPDATE claims"],
        "operator connection; manifest claims that are still private to the group the run gave them",
    ),
    row(
        "epigraph-cli",
        "operator/restrict.rs",
        "run_batch",
        &["UPDATE claims"],
        "operator connection; the batch's claims that are still public, moved to the named group",
    ),
    row(
        "epigraph-cli",
        "operator/restrict.rs",
        "write_rows",
        &["UPDATE {name}"],
        "operator connection; rows of one table by primary key, from the plan or the manifest",
    ),
    row(
        "epigraph-cli",
        "operator/reverse.rs",
        "run_batch",
        &["UPDATE claims"],
        "operator connection; manifest claims that still have the owner the run wrote",
    ),
    row(
        "epigraph-cli",
        "operator/split_paper.rs",
        "repoint",
        &["UPDATE edges"],
        "operator connection; the named edges, only while they still start at the paper being split",
    ),
    row(
        "epigraph-cli",
        "operator/split_paper.rs",
        "reverse_inner",
        &["DELETE papers", "UPDATE edges", "UPDATE edges"],
        "operator connection; manifest edges still in place, and a new paper no edge uses",
    ),
    row(
        "epigraph-cli",
        "operator/tables.rs",
        "write_tenancy",
        &["UPDATE {name}"],
        "operator connection; rows of one table by primary key, the tenancy its caller planned",
    ),
    row(
        "epigraph-cli",
        "operator/type_retirements.rs",
        "apply_batch",
        &["UPDATE claims"],
        "operator connection; the batch's planned claims, their retirement columns only",
    ),
    row(
        "epigraph-cli",
        "operator/type_retirements.rs",
        "reverse_locked",
        &["UPDATE claims"],
        "operator connection; manifest claims that still hold the retirement the run wrote",
    ),
    row(
        "epigraph-cli",
        "operator/workflow_edges.rs",
        "reverse",
        &["UPDATE edges"],
        "operator connection; manifest edges that still have the owner and visibility the run wrote",
    ),
    row(
        "epigraph-cli",
        "operator/workflow_edges.rs",
        "run",
        &["UPDATE edges"],
        "operator connection; locked edges that still have the owner the plan read and are public",
    ),
    row(
        "epigraph-cli",
        "operator/workflow_submitter.rs",
        "reverse",
        &["UPDATE workflows"],
        "operator connection; manifest workflows, locked and checked against what the run wrote",
    ),
    row(
        "epigraph-cli",
        "operator/workflow_submitter.rs",
        "run",
        &["UPDATE workflows"],
        "operator connection; locked generations of the named workflow, the submitter key only",
    ),
    row(
        "epigraph-cli",
        "recompute_betp.rs",
        "resync_scoped_rows",
        &["UPDATE ds_combined_beliefs"],
        "maintenance connection; one claim's cached rows, each by id, set to the value just folded",
    ),
    row(
        "epigraph-cli",
        "reembed.rs",
        "update_embedding_3072",
        &["UPDATE {table}"],
        "maintenance connection; one row by id whose text is unchanged and which is not sealed",
    ),
    row(
        "epigraph-cli",
        "rerank/core.rs",
        "create_edge",
        &["INSERT edges"],
        "maintenance connection; one edge between two claims the reranker just judged",
    ),
    row(
        "epigraph-cli",
        "truth_mirror.rs",
        "cas_refresh",
        &["UPDATE claims"],
        "maintenance connection; one current claim, compare-and-swapped on the values the plan read",
    ),
    row(
        "epigraph-cli",
        "truth_mirror.rs",
        "restore_into",
        &["UPDATE claims"],
        "maintenance connection; recorded claims that still hold the value the run wrote",
    ),
    row(
        "epigraph-engine",
        "retraction_cascade.rs",
        "const DELETE_EXACT_EDGE_ROWS_SQL",
        &["DELETE mass_functions"],
        "maintenance connection; the sweep's own measured rows of one edge, by id, retracted rows kept",
    ),
    row(
        "epigraph-engine",
        "visibility_act.rs",
        "rebuild_moved_beta_tracks",
        &["DELETE ds_bayesian_divergence"],
        "maintenance connection, refused without a bypass viewer; one locked claim an act moved, rolled back unless applying",
    ),
    row(
        "epigraph-ingest-executor",
        "workflow.rs",
        "execute_plan",
        &["UPDATE claims"],
        "the claim this call just inserted, on its caller's transaction",
    ),
    row(
        "epigraph-ingest-executor",
        "workflow_steps.rs",
        "add_step_as",
        &["INSERT claims"],
        "caller-stamped transaction after the workflow authority check; row security admits the new row",
    ),
    row(
        "epigraph-ingest-executor",
        "workflow_steps.rs",
        "remove_follows_pair",
        &["DELETE edges"],
        "caller-stamped transaction after the workflow authority check; refuses when it removes fewer rows than it read",
    ),
];

type Key = (String, String, String);

/// `(file, function)` to its writes, sorted.
type ByItem = BTreeMap<(String, String), Vec<String>>;

/// Skip whitespace, SQL comments and the quotes around an identifier.
fn skip_gap(sql: &[u8], mut i: usize) -> usize {
    while i < sql.len() {
        if sql[i].is_ascii_whitespace() || sql[i] == b'"' {
            i += 1;
        } else if sql[i..].starts_with(b"--") {
            while i < sql.len() && sql[i] != b'\n' && sql[i] != END {
                i += 1;
            }
        } else if sql[i..].starts_with(b"/*") {
            while i < sql.len() && sql[i] != END && !sql[i..].starts_with(b"*/") {
                i += 1;
            }
            if i < sql.len() && sql[i] != END {
                i += 2;
            }
        } else {
            break;
        }
    }
    i
}

/// The identifier at `i` (empty when there is none) and the offset after it.
fn word(sql: &[u8], i: usize) -> (String, usize) {
    let end = (i..sql.len())
        .find(|&k| !is_ident(sql[k]))
        .unwrap_or(sql.len());
    (String::from_utf8_lossy(&sql[i..end]).into_owned(), end)
}

/// The table a write whose verb ends at `i` names, if it can be a scoped one,
/// and the offset after it.
fn written_table(sql: &[u8], i: usize, upper: bool) -> Option<(String, usize)> {
    let mut i = skip_gap(sql, i);
    loop {
        if sql.get(i) == Some(&END) {
            return upper.then(|| ("<built>".to_string(), i));
        }
        if sql.get(i) == Some(&b'{') {
            let close = i + sql[i..].iter().position(|b| *b == b'}')?;
            let name = String::from_utf8_lossy(&sql[i..=close]).into_owned();
            return upper.then_some((name, close + 1));
        }
        let (name, end) = word(sql, i);
        let name = name.to_ascii_lowercase();
        let next = skip_gap(sql, end);
        match name.as_str() {
            "only" | "table" => i = next,
            "public" if sql.get(next) == Some(&b'.') => i = skip_gap(sql, next + 1),
            _ => {
                return SCOPED_TABLES
                    .contains(&name.as_str())
                    .then_some((name, end))
            }
        }
    }
}

/// Whether an `UPDATE` whose table ends at `i` goes on as a statement: `SET`,
/// after at most `AS` and an alias, or a placeholder or the literal's end where
/// `SET` could follow. The rest is a message naming the statement ("UPDATE
/// claims moved {n} rows", or "UPDATE claims" and nothing more).
fn sets_columns(sql: &[u8], i: usize) -> bool {
    let mut at = skip_gap(sql, i);
    if sql.get(at) == Some(&END) {
        // `"UPDATE claims "` waits for its `SET`; `"UPDATE claims"` is a label.
        return at > i || sql.get(i.wrapping_sub(1)) == Some(&b'}');
    }
    if sql.get(at) == Some(&b'{') {
        return true;
    }
    for _ in 0..3 {
        let (name, end) = word(sql, at);
        if name.eq_ignore_ascii_case("SET") {
            return true;
        }
        if name.is_empty() {
            return false;
        }
        at = skip_gap(sql, end);
    }
    false
}

/// Every scoped write in `source`, test-only code included, as its offset and
/// `VERB table`.
fn writes_in(source: &Source) -> Vec<(usize, String)> {
    let sql = &source.strings;
    let mut out = Vec::new();
    let mut i = 0;
    let mut previous = String::new();
    while i < sql.len() {
        if !is_ident(sql[i]) {
            if sql[i] == END {
                previous.clear();
            }
            i += 1;
            continue;
        }
        let (raw, end) = word(sql, i);
        let verb = raw.to_ascii_uppercase();
        // The second word of a two-word verb.
        let after = |second: &str| {
            let at = skip_gap(sql, end);
            let (w, e) = word(sql, at);
            w.eq_ignore_ascii_case(second).then_some(e)
        };
        let verb_end = match verb.as_str() {
            // `FOR UPDATE`, `FOR NO KEY UPDATE`, `DO UPDATE SET`, `ON UPDATE`.
            "UPDATE" if ["FOR", "KEY", "DO", "ON"].contains(&previous.as_str()) => None,
            "UPDATE" | "TRUNCATE" => Some(end),
            "DELETE" => after("FROM"),
            "INSERT" | "MERGE" => after("INTO"),
            _ => None,
        };
        if let Some(verb_end) = verb_end {
            let table = written_table(sql, verb_end, raw == verb);
            if let Some((table, table_end)) = table {
                if verb != "UPDATE" || table == "<built>" || sets_columns(sql, table_end) {
                    out.push((i, format!("{verb} {table}")));
                }
            }
        }
        previous = verb;
        i = end;
    }
    out
}

/// The scoped writes of one crate's files, `(path under src, text)`, by
/// function; and the ones in no function or constant, as `path:line`.
fn measure(files: Vec<(String, String)>) -> (ByItem, Vec<String>) {
    let mut found = ByItem::new();
    let mut outside = Vec::new();
    for (path, text) in source_files::without_test_module_files(files) {
        let source = Source::read(&text);
        let tests = source.test_only();
        for (at, write) in writes_in(&source) {
            if tests.iter().any(|r| r.contains(&at)) {
                continue;
            }
            match source.item_at(at) {
                Some(item) => found
                    .entry((path.clone(), item.to_string()))
                    .or_default()
                    .push(write),
                None => outside.push(format!("{path}:{} {write}", line_of(&text, at))),
            }
        }
    }
    for writes in found.values_mut() {
        writes.sort();
    }
    (found, outside)
}

fn crate_files(krate: &str) -> Vec<(String, String)> {
    let src = repo_root().join("crates").join(krate).join("src");
    let files: Vec<(String, String)> = rs_files(&src)
        .into_iter()
        .map(|p| {
            let rel = p.strip_prefix(&src).expect("under src");
            let rel = rel.to_string_lossy().replace('\\', "/");
            (rel, std::fs::read_to_string(&p).expect("read source"))
        })
        .collect();
    assert!(!files.is_empty(), "no source read for {krate}");
    files
}

#[test]
fn every_scoped_write_outside_the_repo_layer_is_registered() {
    let mut found: BTreeMap<Key, Vec<String>> = BTreeMap::new();
    let mut wrong = Vec::new();
    for krate in CRATES {
        let (rows, outside) = measure(crate_files(krate));
        for ((file, item), writes) in rows {
            found.insert((krate.to_string(), file, item), writes);
        }
        wrong.extend(
            outside
                .into_iter()
                .map(|o| format!("{krate} {o}: in no function or constant, so no row can name it")),
        );
    }
    let mut registered: BTreeMap<Key, Vec<String>> = BTreeMap::new();
    for r in SCOPED_WRITES {
        let key = (r.krate.into(), r.file.into(), r.item.into());
        let writes = r.writes.iter().map(|w| w.to_string()).collect();
        if registered.insert(key, writes).is_some() {
            wrong.push(format!(
                "{} {}::{} is listed twice",
                r.krate, r.file, r.item
            ));
        }
    }
    for (key @ (krate, file, item), writes) in &found {
        match registered.get(key) {
            None => wrong.push(format!("UNLISTED {krate} {file}::{item} {writes:?}")),
            Some(listed) if listed != writes => wrong.push(format!(
                "CHANGED {krate} {file}::{item}: registered {listed:?}, found {writes:?}"
            )),
            Some(_) => {}
        }
    }
    for (krate, file, item) in registered.keys().filter(|k| !found.contains_key(*k)) {
        wrong.push(format!("GONE {krate} {file}::{item}: delete the row"));
    }
    assert!(
        wrong.is_empty(),
        "scoped writes differ from SCOPED_WRITES. Prefer a repo function in \
         `epigraph-db`; if the statement belongs here, run it on a \
         caller-stamped transaction or a maintenance connection and add a row \
         saying what decides which rows it may touch:\n  {}",
        wrong.join("\n  ")
    );
}

#[test]
fn every_row_gives_a_reason_and_names_a_scanned_crate() {
    for r in SCOPED_WRITES {
        assert!(CRATES.contains(&r.krate), "{} is not scanned", r.krate);
        assert!(
            r.why.trim().len() >= 20 && !r.why.contains('\n'),
            "{}::{} needs a one-line reason",
            r.file,
            r.item
        );
    }
}

/// [`SCOPED_TABLES`] against the list `tenancy_migration_shape.rs` compares
/// with the migrated catalog: its `TIER_A` array and the tables chained to it.
#[test]
fn the_scoped_tables_are_the_catalog_checked_ones() {
    let text = include_str!("tenancy_migration_shape.rs");
    let source = Source::read(text);
    let names = |from: &str, to: &str| -> Vec<String> {
        let code = String::from_utf8_lossy(&source.code).into_owned();
        let start = code
            .find(from)
            .unwrap_or_else(|| panic!("`{from}` is gone"));
        let end = start + code[start..].find(to).expect("the list ends");
        source.strings[start..end]
            .split(|b| *b == END)
            .map(|s| String::from_utf8_lossy(s).trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    };
    let mut listed = names("const TIER_A", "];");
    assert!(listed.len() >= 24, "TIER_A read as {listed:?}");
    let chained = names("let expected: BTreeSet<&str> = TIER_A", ".collect()");
    assert!(
        chained.len() >= 13,
        "the chained tables read as {chained:?}"
    );
    listed.extend(chained);
    listed.sort();
    assert_eq!(listed, SCOPED_TABLES);
}

fn measured(text: &str) -> Vec<(String, Vec<String>)> {
    let (rows, outside) = measure(vec![("a.rs".into(), text.into())]);
    assert!(outside.is_empty(), "{outside:?}");
    rows.into_iter().map(|((_, item), w)| (item, w)).collect()
}

#[test]
fn the_scan_sees_each_form_of_a_scoped_write() {
    for (sql, want) in [
        ("UPDATE claims SET x = 1", "UPDATE claims"),
        ("update public.claims c set x = 1", "UPDATE claims"),
        ("UPDATE ONLY claims SET x = 1", "UPDATE claims"),
        (r#"UPDATE \"claims\" SET x = 1"#, "UPDATE claims"),
        (r#"UPDATE public.\"edges\" SET x = 1"#, "UPDATE edges"),
        ("DELETE FROM edges", "DELETE edges"),
        ("DELETE\n   FROM edges", "DELETE edges"),
        ("DELETE \\\n   FROM edges", "DELETE edges"),
        (r"DELETE FROM\n edges", "DELETE edges"),
        ("UPDATE /* why */ claims SET x = 1", "UPDATE claims"),
        ("INSERT INTO frames (id) VALUES ($1)", "INSERT frames"),
        ("MERGE INTO claims USING t ON true", "MERGE claims"),
        ("TRUNCATE TABLE claims", "TRUNCATE claims"),
        ("UPDATE {table} SET x = 1", "UPDATE {table}"),
        ("UPDATE {} SET x = 1", "UPDATE {}"),
        ("DELETE FROM ", "DELETE <built>"),
        ("UPDATE claims AS c SET x = 1", "UPDATE claims"),
        ("UPDATE claims ", "UPDATE claims"),
        ("UPDATE claims {sets}", "UPDATE claims"),
        (
            "WITH d AS (DELETE FROM edges RETURNING id) SELECT 1",
            "DELETE edges",
        ),
    ] {
        let text = format!("fn f() {{ q(\"{sql}\"); }}");
        assert_eq!(
            measured(&text),
            [("f".to_string(), vec![want.to_string()])],
            "{sql}"
        );
    }
}

#[test]
fn the_scan_reads_past_what_is_not_a_scoped_write() {
    for text in [
        r#"fn f() { q("SELECT 1 FROM claims FOR UPDATE"); }"#,
        r#"fn f() { q("SELECT 1 FROM claims FOR NO KEY UPDATE"); }"#,
        r#"fn f() { q("INSERT INTO agents (id) VALUES ($1) ON CONFLICT DO UPDATE SET x = 1"); }"#,
        r#"fn f() { q("UPDATE agents SET x = 1"); }"#,
        r#"fn f() { q("UPDATE claims_archive SET x = 1"); }"#,
        r#"fn f() { println!("update {n} rows"); }"#,
        r#"fn f() { q().context("UPDATE claims"); }"#,
        r#"fn f() { bail!("UPDATE claims moved {n} row(s)"); }"#,
        r#"/* q("UPDATE claims") */ fn f() {} // "DELETE FROM edges""#,
        r#"#[cfg(test)] mod t { fn f() { q("UPDATE claims SET x = 1"); } }"#,
        r#"#[cfg(all(test, feature = "db"))] fn f() { q("DELETE FROM edges"); }"#,
    ] {
        assert!(measured(text).is_empty(), "{text}: {:?}", measured(text));
    }
}

#[test]
fn the_scan_names_the_function_and_counts_every_statement() {
    // Below a test module, in a raw string, beside a `'"'` and a lifetime.
    let text = r##"
        #[cfg(test)]
        mod tests { fn t() { q("DELETE FROM claims"); } }
        const SQL: &str = "DELETE FROM evidence";
        fn outer<'a>(s: &'a str) -> char {
            q(r#"UPDATE claims SET x = "y""#);
            q("UPDATE claims SET x = 2");
            fn inner() { q("DELETE FROM edges"); }
            '"'
        }
        #[cfg(any(test, feature = "db"))]
        fn also_shipped() { q("UPDATE frames SET x = 1"); }
    "##;
    let want: &[(&str, &[&str])] = &[
        ("also_shipped", &["UPDATE frames"]),
        ("const SQL", &["DELETE evidence"]),
        ("inner", &["DELETE edges"]),
        ("outer", &["UPDATE claims", "UPDATE claims"]),
    ];
    let got = measured(text);
    let got: Vec<(&str, Vec<&str>)> = got
        .iter()
        .map(|(i, w)| (i.as_str(), w.iter().map(String::as_str).collect()))
        .collect();
    let want: Vec<(&str, Vec<&str>)> = want.iter().map(|(i, w)| (*i, w.to_vec())).collect();
    assert_eq!(got, want);
}
