//! `docs/architecture/mcp-tool-reference.md` holds the mechanics that were
//! moved out of the longest tool descriptions (backlog 52ede4f1 and its
//! splits). A description that moved text there keeps a pointer to its own
//! section, so the detail stays reachable from the text an agent reads.
//!
//! This pins both ends: every listed tool's served description names its
//! section, and the doc has a `## <tool>` heading for it. Any description that
//! points into the doc must point at a section that exists.
//!
//! No DB: the doc is read from the repository and the descriptions from the
//! router-derived tool JSON `tools/list` serves.

use std::path::PathBuf;

const DOC: &str = "docs/architecture/mcp-tool-reference.md";

/// Every tool whose description was trimmed into the reference doc.
const POINTED: &[&str] = &[
    "ingest_document_inline",
    "ingest_document_spine",
    "ingest_document",
    "ingest_workflow",
    "add_step",
    "delete_step",
    "deprecate_workflow",
    "report_hierarchical_outcome",
    "resolve_backlog_item",
    "narrow_claims",
    // Trimmed to at most 2,000 characters by backlog 12244c11 (split 3/4).
    "link_epistemic",
    "submit_ds_evidence",
    "mark_duplicate",
    "recall_with_context",
    "find_agent",
    "improve_workflow_hierarchy",
    "get_claim",
    "evolve_step",
    "store_workflow",
    "update_with_evidence",
    "consolidate_claims",
    "recall",
    "link_hierarchical",
    "get_workflow_plan",
    "verify_claim",
    "submit_claim",
    "memorize",
    // Trimmed under the per-tool cap when the 2026-12-06 staging merge
    // combined batches that grew them past their ceilings.
    "supersede_claim",
    "batch_submit_claims",
    // Trimmed under the 2026-12-14 1,500-character cap with no allowlist
    // (backlog a4fd4332, split 4/4; the cap is now a 3,000-character
    // backstop, ruling b5a6b4b5). Their usage detail is back in the
    // description (backlog 979ff4dd). A section stays where it still holds
    // text the description leaves out; a tool whose section held only its
    // pre-trim text, now fully back, lost the section and its pointer.
    "backfill_embeddings",
    "link_alternative",
    "patch_edge",
    "query_claims",
    "recompute_beliefs",
];

fn doc() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(DOC);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{} must exist: {e}", path.display()))
}

fn tools() -> Vec<(String, String)> {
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

fn has_section(doc: &str, tool: &str) -> bool {
    doc.lines().any(|l| l.trim_end() == format!("## {tool}"))
}

#[test]
fn every_trimmed_description_points_at_its_section() {
    let all = tools();
    let d = doc();
    for tool in POINTED {
        let (_, desc) = all
            .iter()
            .find(|(n, _)| n == tool)
            .unwrap_or_else(|| panic!("{tool} is registered"));
        let pointer = format!("Details: {DOC}#{tool}");
        assert!(
            desc.contains(&pointer),
            "{tool}'s description must end with {pointer:?}; got: {desc}"
        );
        assert!(
            has_section(&d, tool),
            "{DOC} must have a `## {tool}` section"
        );
    }
}

/// A pointer to a section that does not exist is a dead link in the one text
/// every client reads: every `mcp-tool-reference.md#<anchor>` in any served
/// description names a `## <anchor>` heading.
#[test]
fn every_pointer_into_the_doc_resolves() {
    let d = doc();
    let needle = format!("{DOC}#");
    let mut seen = 0;
    for (name, desc) in tools() {
        for (at, _) in desc.match_indices(&needle) {
            let anchor: String = desc[at + needle.len()..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .collect();
            assert!(
                has_section(&d, &anchor),
                "{name}'s description points at {DOC}#{anchor}, which has no `## {anchor}` section"
            );
            seen += 1;
        }
    }
    assert!(
        seen >= POINTED.len(),
        "CALIBRATION: expected at least {} pointers, found {seen}",
        POINTED.len()
    );
}

fn description(tool: &str) -> String {
    tools()
        .into_iter()
        .find(|(n, _)| n == tool)
        .unwrap_or_else(|| panic!("{tool} is registered"))
        .1
}

/// Trimming must not drop the condition a rule holds under, or the short text
/// states a rule the code does not apply.
///
/// * `ingest_workflow`: the fallback to the highest earlier generation of the
///   same `canonical_name` does not apply when `parent_canonical_name` names a
///   different lineage at a missing generation; that row is stored with no
///   parent (`WorkflowRepository::resolve_ingest_parent`).
/// * `add_step`: on stdio the server's agent must read the workflow and be a
///   live writer of its owner group, whatever the workflow's visibility
///   (ownership P1: `workflow_authority::stdio_workflow_authority` asks
///   `owner_group_arm` of every row it reads, public ones included). The
///   group-workflow condition the pre-P1 text carried no longer holds: a
///   description that brought it back would excuse a public workflow from
///   the owner-group write the code requires.
#[test]
fn trimmed_descriptions_keep_the_conditions_of_their_rules() {
    let ingest = description("ingest_workflow");
    assert!(
        ingest.contains(
            "otherwise the highest existing generation of this canonical_name below it, \
             unless parent_canonical_name names another lineage (then no parent)"
        ),
        "ingest_workflow must scope its parent fallback to the same lineage: {ingest}"
    );
    let add_step = description("add_step");
    assert!(
        add_step.contains(
            "On stdio this server's own agent must read the workflow and be a live writer of \
             its owner group"
        ),
        "add_step must state its stdio rule as the owner-group writer rule: {add_step}"
    );
    assert!(
        !add_step.contains("write a group workflow's group"),
        "add_step must not scope its stdio owner-group rule to group workflows: {add_step}"
    );
}

/// GitHub's heading anchor: lower-case, spaces to `-`, other punctuation
/// dropped (`_` and `-` kept).
fn heading_anchor(heading: &str) -> String {
    heading
        .trim()
        .to_lowercase()
        .chars()
        .filter_map(|c| match c {
            ' ' => Some('-'),
            c if c.is_alphanumeric() || c == '_' || c == '-' => Some(c),
            _ => None,
        })
        .collect()
}

/// A section that other sections link to is shared text, not a per-tool
/// block: removing a tool's section must not take a shared one with it. Every
/// `](#anchor)` link inside the doc names a heading the doc still has.
#[test]
fn every_link_inside_the_doc_resolves() {
    let d = doc();
    let anchors: Vec<String> = d
        .lines()
        .filter(|l| l.starts_with('#'))
        .map(|l| heading_anchor(l.trim_start_matches('#')))
        .collect();
    let mut seen = 0;
    for (at, _) in d.match_indices("](#") {
        let anchor: String = d[at + 3..].chars().take_while(|c| *c != ')').collect();
        assert!(
            anchors.contains(&anchor),
            "{DOC} links to #{anchor}, which no heading in it produces"
        );
        seen += 1;
    }
    assert!(
        seen >= 1,
        "CALIBRATION: expected at least one in-doc link, found {seen}"
    );
}
