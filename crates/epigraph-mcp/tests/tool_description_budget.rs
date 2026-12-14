//! A ratchet on the size of the MCP tool descriptions (backlog 77037030,
//! split 1/4 of 52ede4f1; final ceilings set by split 4/4, backlog a4fd4332).
//!
//! Every client that lists this server's tools pays for every description,
//! on every session, before it has asked a single question. The descriptions
//! grew one sentence at a time with nothing to push back, so this test holds
//! the line:
//!
//! * the sum of every tool's description is at most [`TOTAL_CEILING`];
//! * every tool's description is at most [`PER_TOOL_CAP`], with no exception;
//! * no description narrates history ([`FORBIDDEN_MARKERS`], a backlog id,
//!   or the word `backlog ` outside [`BACKLOG_WORD_ALLOWLIST`]; backlog
//!   12244c11).
//!
//! THE CEILINGS ONLY GO DOWN (backlog 52ede4f1). Never raise one to make a
//! longer description pass: keep the caller-visible contract in the
//! description and move mechanics, edge cases and history to the tool's
//! section of docs/architecture/mcp-tool-reference.md (ending the
//! description with its `Details:` pointer). Moving text into parameter
//! descriptions is not a trim: the schema reaches the same context.
//!
//! Lengths are counted in characters (`char`s), not bytes: an em-dash costs a
//! reader one character whatever its UTF-8 width.

/// The ceiling on the sum of every tool's description, in characters.
/// Ratchets down only.
///
/// History: 166,000 when the ratchet was introduced (measured 165,905);
/// 146,000 after split 2/4 (backlog f15f136f); 121,000 after split 3/4
/// (backlog 12244c11, measured 117,584, then grown by merged tools to
/// 120,993).
///
/// 100,000 since split 4/4 (backlog a4fd4332) trimmed every description to
/// at most [`PER_TOOL_CAP`] and moved the text it took out, verbatim, to the
/// reference doc: measured 95,301 characters over 122 tools, with every
/// refusal a caller can hit still named in its tool's description. The
/// ceiling sits about 4,700 above that measurement on purpose: tools and
/// descriptions in flight when it was set (about 2,000 to 4,000 characters
/// together) must fit when they merge. The next trim lowers it toward its own
/// measurement.
const TOTAL_CEILING: usize = 100_000;

/// The cap on every tool's description, in characters. There is no
/// allowlist: a description that needs more moves its mechanics to the
/// reference doc.
const PER_TOOL_CAP: usize = 1_500;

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
    let mut out = Vec::new();
    for (name, len) in lengths {
        if *len > PER_TOOL_CAP {
            out.push(format!(
                "tool `{name}`: description is {len} chars, over the {PER_TOOL_CAP}-char cap. \
                 Keep the contract and move mechanics and history to its section of \
                 docs/architecture/mcp-tool-reference.md (the cap has no exceptions, backlog \
                 52ede4f1)"
            ));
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

/// The cap has no exception: for EVERY registered tool, a description one
/// character over [`PER_TOOL_CAP`] is refused by name, and one at the cap is
/// not refused for its size. The allowlist this replaced let 33 tools pass
/// at up to 2,000 characters.
#[test]
fn the_per_tool_cap_has_no_exception() {
    let lengths = description_lengths();
    assert!(
        lengths.len() > 50,
        "CALIBRATION: got {} tools",
        lengths.len()
    );
    for (i, (name, _)) in lengths.iter().enumerate() {
        let named = |v: &[String]| v.iter().any(|m| m.starts_with(&format!("tool `{name}`:")));
        let mut at = lengths.clone();
        at[i].1 = PER_TOOL_CAP;
        assert!(
            !named(&budget_violations(&at)),
            "`{name}` at exactly the cap was refused"
        );
        let mut over = lengths.clone();
        over[i].1 = PER_TOOL_CAP + 1;
        let v = budget_violations(&over);
        assert!(
            named(&v),
            "`{name}` one character over the cap was not refused by name: {v:?}"
        );
    }
}

/// The ratchet bites for EVERY tool: appending 2,000 characters to any one
/// description is a breach whose message names that tool. Run over the real
/// lengths, so a tool missing from the check fails here.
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
