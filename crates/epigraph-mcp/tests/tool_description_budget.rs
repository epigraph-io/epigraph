//! A ratchet on the size of the MCP tool descriptions (backlog 77037030,
//! split 1/4 of 52ede4f1).
//!
//! Every client that lists this server's tools pays for every description,
//! on every session, before it has asked a single question. The descriptions
//! grew one sentence at a time with nothing to push back, so this test holds
//! the line where it is today:
//!
//! * the sum of every tool's description is at most [`TOTAL_CEILING`];
//! * each tool in [`OVERSIZE_ALLOWLIST`] is at most its listed ceiling;
//! * every other tool is at most [`PER_TOOL_CAP`];
//! * no description narrates history ([`FORBIDDEN_MARKERS`], a backlog id,
//!   or the word `backlog ` outside [`BACKLOG_WORD_ALLOWLIST`]; backlog
//!   12244c11).
//!
//! THE CEILINGS ONLY GO DOWN (backlog 52ede4f1). When a description is
//! trimmed, lower its ceiling here (or drop its entry once it fits under
//! [`PER_TOOL_CAP`]) and lower [`TOTAL_CEILING`] with it. Never raise one to
//! make a longer description pass: trim the description, or justify the
//! exception in review. The final target is NO allowlist and a
//! [`TOTAL_CEILING`] of 100,000.
//!
//! Lengths are counted in characters (`char`s), not bytes: an em-dash costs a
//! reader one character whatever its UTF-8 width.

use std::collections::HashMap;

/// The ceiling on the sum of every tool's description, in characters.
/// Ratchets down only; the target is 100_000.
///
/// Set at the measured total when this ratchet was introduced (165,905
/// characters), rounded up to the next 1,000. The backlog item proposed
/// 160,000, which today's descriptions already exceed; reaching it is
/// description trimming, the later splits of 52ede4f1.
///
/// Lowered to 146,000 (measured 145,910) when split 2/4 (backlog f15f136f)
/// trimmed the five ingest/workflow descriptions to at most 2,000 characters
/// each and moved their mechanics to docs/architecture/mcp-tool-reference.md.
/// find_cross_source_matches then grew by 71 characters to say how new
/// claims get matched (backlog 4194b4a7). The five were then trimmed under
/// 1,900 each so that the open PRs growing other descriptions still fit:
/// measured total 145,539.
///
/// Lowered to 121,000 when split 3/4 (backlog 12244c11) trimmed the
/// remaining 18 descriptions over 2,000 characters (moving their mechanics
/// and history to the reference doc) and the three dormant triple/entity
/// tools left the manifest (backlog 164ff184): measured 117,584 with the
/// same change's two one-sentence contract additions (recall's historical
/// path, the novelty gate's corroboration). The ceiling sits above that
/// measurement on purpose: changes open at the same time add three new tools
/// (1,712 characters together) and grow two more descriptions, and a ceiling
/// at 118,000 would fail them all when they merge. The next trim lowers it to
/// its own measurement.
const TOTAL_CEILING: usize = 121_000;

/// The cap on any one tool's description that is not in
/// [`OVERSIZE_ALLOWLIST`], in characters.
const PER_TOOL_CAP: usize = 1_500;

/// Every tool whose description was over [`PER_TOOL_CAP`] when this ratchet
/// was introduced, each at its length then, rounded up to the next 100.
/// Split 3/4 (backlog 12244c11) trimmed every description to at most 2,000
/// characters, lowered each trimmed tool's entry to its new length rounded
/// up to the next 100, and dropped the entries of the five tools it brought
/// under [`PER_TOOL_CAP`]. [`every_allowlist_ceiling_is_tight`] holds every
/// entry to that rule, so a trimmed description cannot leave slack behind.
/// Entries only shrink or leave; none is ever added or raised. ONE exception,
/// recorded here: the 2026-11-28 staging merge re-measured six entries (and
/// added `find_workflow`) at the sizes the same batch's PRs reached when they
/// documented new behaviour in the same change as this ratchet (the ingest
/// `wait` default, recall's `route`, the contradiction guard, the hidden
/// deprecate_workflow fork, the self-reported promotion flag); every one is
/// trimming work under backlog 52ede4f1, not a precedent.
const OVERSIZE_ALLOWLIST: &[(&str, usize)] = &[
    ("add_step", 1_900),
    ("apply_label_dedup", 2_000),
    ("batch_submit_claims", 1_800),
    ("check_already_ingested", 1_800),
    ("consolidate_claims", 1_600),
    ("delete_step", 1_900),
    ("deprecate_workflow", 2_000),
    ("evolve_step", 1_800),
    ("export_provenance_prov_o", 1_700),
    ("find_workflow", 1_600),
    ("get_claim", 1_600),
    ("improve_workflow_hierarchy", 1_700),
    ("ingest_document", 1_900),
    ("ingest_document_inline", 1_900),
    ("ingest_document_spine", 1_900),
    ("ingest_workflow", 1_900),
    ("link_epistemic", 1_900),
    ("list_workflows", 1_800),
    ("mark_duplicate", 1_900),
    ("memorize", 1_700),
    ("patch_claim", 1_600),
    ("patch_edge", 1_600),
    ("plan_label_dedup", 2_000),
    ("recall_with_context", 1_600),
    ("recompute_beliefs", 1_700),
    ("report_hierarchical_outcome", 1_800),
    ("report_workflow_outcome", 1_700),
    ("resolve_backlog_item", 1_800),
    ("retract_bba", 1_800),
    ("store_workflow", 1_700),
    ("submit_claim", 2_000),
    ("submit_ds_evidence", 1_700),
    ("supersede_claim", 1_700),
    ("unmark_duplicate", 1_700),
    ("update_with_evidence", 1_700),
];

/// Every tool's name and description length in characters (a tool with no
/// description counts 0).
fn description_lengths() -> Vec<(String, usize)> {
    let tools = epigraph_mcp::EpiGraphMcpFull::all_tools_json();
    tools
        .as_array()
        .expect("all_tools_json returns an array")
        .iter()
        .map(|t| {
            let name = t["name"]
                .as_str()
                .expect("every tool has a name")
                .to_string();
            let len = t["description"].as_str().map_or(0, |d| d.chars().count());
            (name, len)
        })
        .collect()
}

/// Every way `lengths` breaks the budget, one message per breach (empty when
/// it fits). Each message names the tool (or the total) and its size.
fn budget_violations(lengths: &[(String, usize)]) -> Vec<String> {
    let allow: HashMap<&str, usize> = OVERSIZE_ALLOWLIST.iter().copied().collect();
    let mut out = Vec::new();
    for (name, len) in lengths {
        match allow.get(name.as_str()) {
            Some(&ceiling) if *len > ceiling => out.push(format!(
                "tool `{name}`: description is {len} chars, over its allowlisted ceiling of \
                 {ceiling}. Trim it (the ceilings only go down, backlog 52ede4f1), or justify \
                 the exception in review"
            )),
            Some(_) => {}
            None if *len > PER_TOOL_CAP => out.push(format!(
                "tool `{name}`: description is {len} chars, over the {PER_TOOL_CAP}-char cap. \
                 Trim it, or justify the exception in review (the allowlist only shrinks, \
                 backlog 52ede4f1)"
            )),
            None => {}
        }
    }
    let total: usize = lengths.iter().map(|(_, len)| len).sum();
    if total > TOTAL_CEILING {
        out.push(format!(
            "all tool descriptions total {total} chars, over TOTAL_CEILING = {TOTAL_CEILING}. \
             Trim descriptions rather than raise the ceiling (backlog 52ede4f1)"
        ));
    }
    out
}

#[test]
fn tool_descriptions_fit_the_budget() {
    let lengths = description_lengths();
    assert!(
        lengths.len() > 50,
        "CALIBRATION: expected the full kernel tool list, got {} tools",
        lengths.len()
    );
    let violations = budget_violations(&lengths);
    let mut oversize: Vec<&(String, usize)> = lengths
        .iter()
        .filter(|(_, len)| *len > PER_TOOL_CAP)
        .collect();
    oversize.sort();
    assert!(
        violations.is_empty(),
        "MCP tool descriptions are over budget:\n  {}\n(oversize tools now: {oversize:?}; \
         total {})",
        violations.join("\n  "),
        lengths.iter().map(|(_, len)| len).sum::<usize>()
    );
}

/// Every allowlist entry names a registered tool, so a renamed or deleted tool
/// cannot leave a stale ceiling behind for a new tool of the old name.
#[test]
fn every_allowlisted_tool_is_registered() {
    let names: Vec<String> = description_lengths().into_iter().map(|(n, _)| n).collect();
    for (name, _) in OVERSIZE_ALLOWLIST {
        assert!(
            names.iter().any(|n| n == name),
            "OVERSIZE_ALLOWLIST names `{name}`, which is not a registered tool: drop the entry"
        );
    }
}

/// Every way an allowlist entry is looser than its rule (empty when every
/// entry is tight): the tool must still be over [`PER_TOOL_CAP`] (else the
/// cap already covers it and the entry must go), and its ceiling must be its
/// length rounded up to the next 100, no higher (else a trimmed description
/// left slack a later sentence could fill unrefused).
fn slack_violations(lengths: &[(String, usize)], allowlist: &[(&str, usize)]) -> Vec<String> {
    let mut out = Vec::new();
    for (name, ceiling) in allowlist {
        let Some((_, len)) = lengths.iter().find(|(n, _)| n == name) else {
            continue; // every_allowlisted_tool_is_registered reports it
        };
        if *len <= PER_TOOL_CAP {
            out.push(format!(
                "tool `{name}` is {len} chars, under the {PER_TOOL_CAP}-char cap: drop its \
                 OVERSIZE_ALLOWLIST entry ({ceiling})"
            ));
        } else if *ceiling >= len + 100 {
            out.push(format!(
                "tool `{name}` is {len} chars but its OVERSIZE_ALLOWLIST ceiling is {ceiling}: \
                 lower it to {} (its length rounded up to the next 100)",
                len.div_ceil(100) * 100
            ));
        }
    }
    out
}

/// THE CEILINGS ONLY GO DOWN, and they follow the descriptions down: an entry
/// whose tool was trimmed under the cap is dropped, and every other entry sits
/// within 100 characters of its tool's length. Review finding on backlog
/// 12244c11: entries left at 2,000 for tools trimmed to 1,300 let a later
/// change grow them by 700 characters with every budget test green.
#[test]
fn every_allowlist_ceiling_is_tight() {
    let lengths = description_lengths();
    let violations = slack_violations(&lengths, OVERSIZE_ALLOWLIST);
    assert!(
        violations.is_empty(),
        "OVERSIZE_ALLOWLIST has slack:\n  {}",
        violations.join("\n  ")
    );
    // The check bites: an entry with 100 chars of slack, and one for a tool
    // under the cap, are each refused by name.
    let synthetic = vec![("big".to_string(), 1_650), ("small".to_string(), 1_400)];
    let v = slack_violations(&synthetic, &[("big", 1_750), ("small", 1_500)]);
    assert!(v.iter().any(|m| m.contains("`big`")), "{v:?}");
    assert!(v.iter().any(|m| m.contains("`small`")), "{v:?}");
    assert!(slack_violations(&synthetic, &[("big", 1_700)]).is_empty());
}

/// The ratchet bites for EVERY tool: appending 2,000 characters to any one
/// description is a breach whose message names that tool. Run over the real
/// lengths, so an allowlist ceiling set with too much headroom (or a tool
/// missing from the check) fails here.
#[test]
fn growing_any_one_description_by_2000_chars_is_refused_by_name() {
    let lengths = description_lengths();
    assert!(
        budget_violations(&lengths).is_empty(),
        "CALIBRATION: the real descriptions must fit before growing one"
    );
    for i in 0..lengths.len() {
        let mut grown = lengths.clone();
        grown[i].1 += 2_000;
        let name = &grown[i].0;
        let violations = budget_violations(&grown);
        assert!(
            violations
                .iter()
                .any(|v| v.starts_with(&format!("tool `{name}`:"))),
            "appending 2,000 chars to `{name}` was not refused by name: {violations:?}"
        );
    }
}

/// Markers of history narration, which a description must not carry: the
/// caller-visible contract is what the call does now, and how it came to do
/// it belongs in docs/architecture/mcp-tool-reference.md (backlog 12244c11).
/// Matched case-sensitively, so a sentence may still start "Before ...".
const FORBIDDEN_MARKERS: &[&str] = &["before batch", "batch H-"];

/// The tools whose description may say `backlog ` (the word in any case,
/// followed by a space), each because its subject is backlog items
/// themselves. Every other description is refused the marker. An id citation
/// (`backlog` followed by eight hex digits) is refused everywhere, these tools
/// included.
const BACKLOG_WORD_ALLOWLIST: &[(&str, &str)] = &[
    ("resolve_backlog_item", "it retires a backlog claim"),
    (
        "query_claims_by_label",
        "its example query is the open-backlog label set",
    ),
    (
        "query_undecomposed_claims",
        "it tells the caller not to file its atomic rows as backlog items",
    ),
];

/// Every marker breach in one description, one message each.
fn marker_violations(name: &str, description: &str) -> Vec<String> {
    let mut out = Vec::new();
    for marker in FORBIDDEN_MARKERS {
        if description.contains(marker) {
            out.push(format!(
                "tool `{name}`: description narrates history ({marker:?}); move it to \
                 docs/architecture/mcp-tool-reference.md"
            ));
        }
    }
    // Case-insensitive: "Backlog 52ede4f1" at a sentence start is the same
    // citation. ASCII lower-casing keeps every byte offset.
    let lower = description.to_ascii_lowercase();
    for (at, _) in lower.match_indices("backlog ") {
        let id: String = lower[at + "backlog ".len()..].chars().take(8).collect();
        if id.len() == 8 && id.chars().all(|c| c.is_ascii_hexdigit()) {
            out.push(format!(
                "tool `{name}`: description cites a backlog id (`backlog {id}`); the \
                 contract is what the call does, not which item changed it"
            ));
        }
    }
    let allowed = BACKLOG_WORD_ALLOWLIST.iter().any(|(t, _)| *t == name);
    if !allowed && lower.contains("backlog ") {
        out.push(format!(
            "tool `{name}`: description says \"backlog \"; reword it, or (only when the \
             tool's subject is backlog items) add it to BACKLOG_WORD_ALLOWLIST"
        ));
    }
    out
}

fn descriptions() -> Vec<(String, String)> {
    epigraph_mcp::EpiGraphMcpFull::all_tools_json()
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

#[test]
fn no_description_narrates_history() {
    let all = descriptions();
    assert!(all.len() > 50, "CALIBRATION: got {} tools", all.len());
    let violations: Vec<String> = all
        .iter()
        .flat_map(|(n, d)| marker_violations(n, d))
        .collect();
    assert!(
        violations.is_empty(),
        "tool descriptions narrate history:\n  {}",
        violations.join("\n  ")
    );
}

/// The marker check bites: each marker, and a backlog id, is refused in a
/// description, an id is refused even for an allowlisted tool (in either
/// case), and the plain word passes only for an allowlisted tool.
#[test]
fn the_marker_check_refuses_each_marker() {
    for marker in FORBIDDEN_MARKERS {
        let d = format!("Does a thing; {marker} it did another.");
        assert_eq!(
            marker_violations("recall", &d).len(),
            1,
            "{marker:?} passed"
        );
    }
    assert!(!marker_violations("resolve_backlog_item", "see backlog 52ede4f1.").is_empty());
    assert!(!marker_violations("recall", "drains the backlog quickly").is_empty());
    assert!(!marker_violations("resolve_backlog_item", "See Backlog 52ede4f1.").is_empty());
    assert!(!marker_violations("recall", "Backlog drains quickly.").is_empty());
    assert!(marker_violations("resolve_backlog_item", "retires a backlog claim").is_empty());
    assert!(marker_violations("recall", "Before a write, it reads.").is_empty());
}

/// Every allowlisted tool is registered and still says the word, so the
/// allowlist cannot outlive its reason.
#[test]
fn every_backlog_word_allowlist_entry_is_live() {
    let all = descriptions();
    for (tool, why) in BACKLOG_WORD_ALLOWLIST {
        let (_, d) = all.iter().find(|(n, _)| n == tool).unwrap_or_else(|| {
            panic!("BACKLOG_WORD_ALLOWLIST names `{tool}`, which is not registered")
        });
        assert!(
            d.to_ascii_lowercase().contains("backlog "),
            "`{tool}` ({why}) no longer says \"backlog \": drop its BACKLOG_WORD_ALLOWLIST entry"
        );
    }
}
