//! A tool description carries the usage detail an agent needs to call the
//! tool correctly, and only history stays out of it.
//!
//! MCP clients use progressive disclosure: an agent loads a description only
//! when it looks the tool up, so a description is held to loose backstops
//! (`tool_description_budget.rs`), not to a tight length. A trim to a
//! 1,500-character cap moved usage detail of 52 tools into
//! docs/architecture/mcp-tool-reference.md purely to save space: inputs and how
//! they interact, defaults, refusals, response fields, and which neighbouring
//! tool to use instead. That detail is back in the descriptions (backlog
//! 979ff4dd), and this file pins one or two phrases of it per tool so the next
//! trim cannot move it out again. It also refuses history narration (decision
//! labels, migration numbers, backlog ids, "before this tool" stories), which
//! tells a caller nothing about the call.
//!
//! Each needle is a phrase of the contract, not a whole sentence, so the
//! wording around it may still change. Asserted against
//! `EpiGraphMcpFull::all_tools_json()`, the same router-derived JSON
//! `tools/list` serves. No DB.

use epigraph_mcp::EpiGraphMcpFull;

/// (tool, phrase its description must carry, what the phrase tells a caller).
const USAGE_DETAIL: &[(&str, &str, &str)] = &[
    (
        "add_step",
        "an append to a workflow with a non-public executes edge or no integer plan_index",
        "when the response's plan_index is null",
    ),
    (
        "apply_label_dedup",
        "the loser becomes non-current, keeps its labels and evidence",
        "what a cluster mark does to each loser",
    ),
    (
        "backfill_embeddings",
        "Errors if the server has no OPENAI_API_KEY and dry_run is false",
        "the no-embedder refusal and how dry_run avoids it",
    ),
    (
        "batch_submit_claims",
        "with its deduplicated block when it repeats an earlier entry or an existing claim",
        "where a per-entry dedup shows up",
    ),
    (
        "check_already_ingested",
        "query_paper's claim_count is paper-wide and cannot answer for one chunk",
        "which neighbouring read cannot answer per chunk",
    ),
    (
        "consolidate_claims",
        "merged_content and confidence are refused",
        "the identity-mode refusal",
    ),
    (
        "countersign_authorship",
        "so asserted_claims does not move",
        "what confirm does not change",
    ),
    (
        "delete_step",
        "the steps before and after the removed one are linked with a new step_follows edge",
        "how the chain stays whole",
    ),
    (
        "deprecate_workflow",
        "operation atoms are never retired",
        "what a hierarchical deprecate leaves alone",
    ),
    (
        "deprecate_workflow",
        "An id that is neither a claim you can read nor a workflows row is an error",
        "the unknown-id error",
    ),
    (
        "evolve_step",
        "the new claim records supersedes = parent",
        "the lineage field 'supersedes' writes",
    ),
    (
        "export_provenance_prov_o",
        "refutes, contradicts, corroborates and a successor's supersedes are not ancestry",
        "which edges the ancestor walk skips",
    ),
    (
        "find_agent",
        "an ORCID matches with or without hyphens or the orcid.org prefix",
        "the accepted ORCID forms",
    ),
    (
        "find_workflow",
        "the newest head with is_current=true, the one evolve_step acts on",
        "which head evolved_steps reports",
    ),
    (
        "get_claim",
        "shown only to the agent's linked human and admins",
        "who sees prompt_snapshot",
    ),
    (
        "get_workflow_plan",
        "it is informational and does not prove the plan complete",
        "what digest_echo does not prove",
    ),
    (
        "improve_workflow_hierarchy",
        "a group-private lineage stays in its group, which the calling agent must write",
        "the visibility a new generation keeps",
    ),
    (
        "ingest_document",
        "check query_paper(document_key)'s claim_count before treating it as failed",
        "what to do after a dropped connection",
    ),
    (
        "ingest_document_inline",
        "Omit source_text for AUTHORED records (no verbatim guard; one call suffices)",
        "when the spine phase is not needed",
    ),
    (
        "ingest_document_spine",
        "a different paper sharing a heading or boilerplate paragraph does NOT dedup against it",
        "the scope of the per-document dedup",
    ),
    (
        "ingest_workflow",
        "never reuse the thesis as a phase summary",
        "an input rule of the extraction",
    ),
    (
        "link_alternative",
        "Deliberately inert at write time",
        "that the pair moves no belief when written",
    ),
    (
        "link_epistemic",
        "used instead of contradicts for a caveat",
        "when to use qualifies",
    ),
    (
        "link_hierarchical",
        "A reference touching a group-private workflow takes that group's tenancy, so you must write that group",
        "the tenancy of a workflow reference",
    ),
    (
        "list_workflows",
        "A walk is not a snapshot",
        "what paging can miss",
    ),
    (
        "mark_duplicate",
        "Use POST /api/v1/claims/:id/dedup for audit-trail provenance",
        "the neighbouring call that keeps provenance",
    ),
    (
        "memorize",
        "Tags are persisted as claim labels, queryable via `query_claims_by_label`",
        "where tags go and how to read them",
    ),
    (
        "patch_claim",
        "leaves a provenance_log row holding each changed field's value before and after; \
         a stdio call has no token and leaves none",
        "that the values before and after are recorded, and when not",
    ),
    (
        "patch_claim",
        "REST PATCH /api/v1/claims/:id leaves the same row and refuses the patch when the \
         row is refused",
        "the neighbouring call that never patches without its row",
    ),
    (
        "patch_edge",
        "valid_to accepts an RFC3339 timestamp or the literal \"now\"",
        "the accepted valid_to forms",
    ),
    (
        "patch_edge",
        "this does not invalidate the Dempster-Shafer mass function",
        "that retiring an edge leaves the target's belief",
    ),
    (
        "patch_edge",
        "it needs a live admin of the workflow's owner group (WEX02)",
        "who changes a private plan's executes edge",
    ),
    (
        "delete_edge",
        "it needs a live admin of the workflow's owner group (WEX02)",
        "who takes a step out of a private plan through the edge tools",
    ),
    (
        "plan_label_dedup",
        "label dedup is index bookkeeping, never a merge of knowledge claims",
        "when not to use this tool",
    ),
    (
        "publicize_claims",
        "every agent is refused, whatever memberships it holds",
        "the person-only rule",
    ),
    (
        "query_claims",
        "an inverted window or a negative offset is refused as invalid params",
        "the paging refusal",
    ),
    (
        "query_paper",
        "pending_countersign=true marks an author the ingester named without being or operating them",
        "what pending_countersign means",
    ),
    (
        "query_undecomposed_claims",
        "This list's row count is not a progress measure",
        "what not to read from the row count",
    ),
    (
        "recall",
        "absent on the embedder-down lexical fallback",
        "when candidate_pool_saturated is missing",
    ),
    (
        "recall_with_context",
        "it is rejected with paper_doi_filter",
        "the diverse=true refusal",
    ),
    (
        "recompute_beliefs",
        "Target by `claim_ids` (explicit), `labels` (e.g. a paper's claim set), or neither",
        "the three ways to select claims",
    ),
    (
        "report_hierarchical_outcome",
        "a `quality` outside [0, 1] is refused before anything is written",
        "the quality range refusal",
    ),
    (
        "report_workflow_outcome",
        "Legacy flat workflow claim IDs are still supported",
        "that flat ids are accepted",
    ),
    (
        "report_workflow_outcome",
        "the claim's truth_value is NOT written (truth_written=false, truth_after=truth_before)",
        "what a non-writer's flat report changes",
    ),
    (
        "resolve_backlog_item",
        "'scan-pending' means the fix has not yet been checked against the running system",
        "what scan-pending means",
    ),
    (
        "retire_match_candidate",
        "Without one nothing changes and the retirement is recorded as a deferred request for the operator's replay",
        "what happens without a maintenance connection",
    ),
    (
        "retract_bba",
        "set to the explicit vacuous value Bel 0, Pl 1, BetP 0.5, not_enough_info",
        "the belief when no BBA remains",
    ),
    (
        "set_source_reliability",
        "A key that is not lowercase never applies",
        "the key-case rule",
    ),
    (
        "store_workflow",
        "never changed by a re-ingest",
        "that the submitter is fixed",
    ),
    (
        "submit_bug_report",
        "there is no dedup, no similarity check and no hint about other reports",
        "what the answer never carries",
    ),
    (
        "submit_claim",
        "Supports all evidence types",
        "the evidence types accepted",
    ),
    (
        "submit_ds_evidence",
        "combination_method and gamma are DEPRECATED and do not change the belief",
        "deprecated parameters that do nothing",
    ),
    (
        "supersede_claim",
        "Use mark_duplicate to mark a duplicate WITHOUT creating a new claim",
        "the neighbouring tool for a duplicate",
    ),
    (
        "unmark_duplicate",
        "Rows a later write has changed are left as they are and counted as drifted",
        "what an un-mark leaves alone",
    ),
    (
        "unretract_bba",
        "either may un-retract a retraction the other made",
        "that either authority arm may undo the other's retraction",
    ),
    (
        "update_labels",
        "as principal, never the claim's author",
        "whom the admin path records",
    ),
    (
        "update_with_evidence",
        "On a claim you can write, evidence_owner=\"claim_owner\", truth_written=true and cache_written=true",
        "the response fields on a writable claim",
    ),
    (
        "verify_claim",
        "A revoked, pending, out-of-window or seed-derived key verifies nothing",
        "which keys are refused",
    ),
];

fn tools() -> Vec<(String, String)> {
    EpiGraphMcpFull::all_tools_json()
        .as_array()
        .expect("all_tools_json returns an array")
        .iter()
        .map(|t| {
            (
                t["name"]
                    .as_str()
                    .expect("every tool has a name")
                    .to_string(),
                t["description"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

fn description(name: &str) -> String {
    tools()
        .into_iter()
        .find(|(n, _)| n == name)
        .unwrap_or_else(|| panic!("{name} is registered on the router"))
        .1
}

#[test]
fn every_restored_usage_detail_is_in_its_tools_description() {
    let missing: Vec<String> = USAGE_DETAIL
        .iter()
        .filter(|(tool, needle, _)| !description(tool).contains(needle))
        .map(|(tool, needle, why)| format!("`{tool}` lacks {needle:?} ({why})"))
        .collect();
    assert!(
        missing.is_empty(),
        "a tool description dropped usage detail an agent needs to call it; \
         descriptions are held to loose backstops, so keep it:\n  {}",
        missing.join("\n  ")
    );
}

/// The history markers a description must not carry, each with the reason it
/// tells a caller nothing. Matched case-insensitively. `migration[s] <digit>`,
/// `backlog <8 hex>`, a bare decision label (`D` and digits) and a batch name
/// (`batch` and a capital letter then a digit or `-`) are matched by
/// `narrates_history` below.
const HISTORY_PHRASES: &[(&str, &str)] = &[
    (
        "operator decision",
        "a decision label, not a rule of the call",
    ),
    ("operator ruling", "a ruling label, not a rule of the call"),
    (
        "before this tool",
        "how things were done before the tool existed",
    ),
    (
        "claude.md",
        "an internal policy document, not the call's contract",
    ),
];

/// Up to 16 characters of `d` from byte offset `at`, cut on a character
/// boundary (a description holds multi-byte characters such as `—`).
fn snippet(d: &str, at: usize) -> String {
    d[at..].chars().take(16).collect()
}

/// Every history marker in `d`: the fixed phrases, `migration ` or
/// `migrations ` followed by a digit (a migration number), `backlog `
/// followed by eight hex digits (a backlog id), a word that is `D` and digits
/// (a decision label) and `batch ` followed by a capital letter and a digit
/// or `-` (a batch name).
fn narrates_history(d: &str) -> Vec<String> {
    let lower = d.to_lowercase();
    let mut found: Vec<String> = HISTORY_PHRASES
        .iter()
        .filter(|(p, _)| lower.contains(p))
        .map(|(p, why)| format!("{p:?} ({why})"))
        .collect();
    for prefix in ["migration ", "migrations "] {
        for (at, _) in lower.match_indices(prefix) {
            if lower[at + prefix.len()..].starts_with(|c: char| c.is_ascii_digit()) {
                found.push(format!("a migration number at {:?}", snippet(&lower, at)));
            }
        }
    }
    for (at, _) in lower.match_indices("backlog ") {
        let rest = &lower[at + "backlog ".len()..];
        let hex = rest.chars().take_while(char::is_ascii_hexdigit).count();
        if hex >= 8 {
            found.push(format!("a backlog id at {:?}", snippet(&lower, at)));
        }
    }
    for word in d.split(|c: char| !c.is_alphanumeric()) {
        let mut chars = word.chars();
        if chars.next() == Some('D') && word.len() > 1 && chars.all(|c| c.is_ascii_digit()) {
            found.push(format!("a decision label {word:?}"));
        }
    }
    for (at, _) in d.match_indices("batch ") {
        let mut rest = d[at + "batch ".len()..].chars();
        if rest.next().is_some_and(|c| c.is_ascii_uppercase())
            && rest.next().is_some_and(|c| c.is_ascii_digit() || c == '-')
        {
            found.push(format!("a batch name at {:?}", snippet(d, at)));
        }
    }
    found
}

#[test]
fn no_description_narrates_history() {
    let offenders: Vec<String> = tools()
        .into_iter()
        .filter_map(|(name, d)| {
            let found = narrates_history(&d);
            (!found.is_empty()).then(|| format!("`{name}`: {}", found.join(", ")))
        })
        .collect();
    assert!(
        offenders.is_empty(),
        "history belongs in docs/architecture/mcp-tool-reference.md, not in the \
         description an agent reads:\n  {}",
        offenders.join("\n  ")
    );
}

/// The history check must be able to fail: each marker it claims to catch is
/// caught, and usage text that merely mentions a migration or the backlog is
/// not.
#[test]
fn the_history_check_catches_each_marker() {
    for d in [
        "Refused (operator decision D9).",
        "Idempotent (migration 042's symmetric index).",
        "Fixed by backlog 979ff4dd.",
        "Before this tool the only way was curl; before this tool existed.",
        "Tracks the gap the CLAUDE.md invariant names.",
        "Idempotent (Migration 042's symmetric index).",
        "Added by migrations 197 and 206.",
        "Refused since D9 \u{2014} see the doc.",
        "A workflow created since batch H-b records its submitter.",
        "Shipped in batch D1214a-20 (migration 42\u{2014}x).",
    ] {
        assert!(!narrates_history(d).is_empty(), "missed a marker in {d:?}");
    }
    for d in [
        "Retire a backlog claim in one call; labels 'backlog' stay.",
        "Runs after the schema migration finishes.",
        "open-backlog queries (exclude_labels=['resolved']) are unaffected",
        "Use batch_submit_claims for many claims; a 3D frame; DS combine.",
        "A batch of up to 50 claims \u{2014} each one is checked.",
    ] {
        assert!(narrates_history(d).is_empty(), "flagged usage text {d:?}");
    }
}

/// Where a description names who a write runs as, it also says who cannot
/// write: on a listener with no authenticated principal, every tool that
/// needs `claims:write` is refused at the per-tool scope gate, while read
/// tools still run there. That is a refusal of the call, not history, so it
/// stays in the description. Every "(your own OAuth agent over HTTP" clause
/// carries it.
#[test]
fn every_calling_agent_clause_says_a_caller_with_no_principal_cannot_write() {
    const CALLER: &str = "your own OAuth agent over HTTP";
    const RULE: &str =
        "your own OAuth agent over HTTP, where a caller with no authenticated principal cannot write;";
    let mut seen = 0;
    let mut missing = Vec::new();
    for (name, d) in tools() {
        let callers = d.matches(CALLER).count();
        seen += callers;
        if d.matches(RULE).count() != callers {
            missing.push(name);
        }
    }
    assert!(
        missing.is_empty(),
        "these descriptions name the calling agent without saying a caller with no \
         authenticated principal cannot write: {missing:?}"
    );
    assert!(
        seen >= 14,
        "CALIBRATION: expected at least 14 calling-agent clauses, found {seen}"
    );
}
