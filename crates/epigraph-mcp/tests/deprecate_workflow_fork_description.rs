//! `deprecate_workflow`'s description says what a cascade does NOT reach
//! (backlog aa2fb722, ruling e5f6a9d7): a fork of the workflow under another
//! canonical_name, private to a group the caller cannot read, belongs to that
//! group. The cascade neither deprecates it nor tells the caller it exists,
//! and it is not a reason to refuse the cascade (only a hidden generation of
//! the SAME lineage is). An agent reading the old text could not tell that
//! "deprecated with cascade" leaves such a fork live.
//!
//! No DB: asserted against the router-derived tool JSON `tools/list` serves.

fn description() -> String {
    description_of("deprecate_workflow")
}

fn description_of(tool: &str) -> String {
    epigraph_mcp::EpiGraphMcpFull::all_tools_json()
        .as_array()
        .expect("all_tools_json returns an array")
        .iter()
        .find(|t| t["name"] == tool)
        .and_then(|t| t["description"].as_str())
        .unwrap_or_else(|| panic!("{tool} is registered with a description"))
        .to_string()
}

#[test]
fn deprecate_workflow_says_a_hidden_fork_under_another_name_is_left_alone() {
    let d = description();
    for needle in [
        "A fork under another canonical_name that you cannot read",
        "belongs to its own group",
        "neither deprecates it nor reports it",
    ] {
        assert!(
            d.contains(needle),
            "deprecate_workflow's description must say {needle:?}; got: {d}"
        );
    }
}

/// A cascade is all-or-nothing over a flat lineage too (operator ruling
/// 18bc6ffd), and the description says who blocks it and how it is told.
#[test]
fn deprecate_workflow_says_one_descendant_blocks_the_whole_cascade() {
    let d = description();
    let needle = "a lineage, flat or hierarchical, with a descendant you can read but do not \
                  administer (a flat refusal names that descendant)";
    assert!(d.contains(needle), "must say {needle:?}; got: {d}");
}

/// `ingest_workflow`'s reference states the authority rule the other workflow
/// sections point at: `claims:admin` adds, it never retires.
#[test]
fn the_shared_authority_rule_keeps_claims_admin_off_retirements() {
    let reference = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/architecture/mcp-tool-reference.md"
    ))
    .expect("the tool reference");
    let rule = reference
        .split("\n## ingest_workflow\n")
        .nth(1)
        .and_then(|rest| rest.split("\n## ").next())
        .and_then(|section| section.split("**Submitter and authority.**").nth(1))
        .expect("ingest_workflow states the rule")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    for needle in [
        "Adding steps or a generation (never a retirement) has one more arm",
        "Deleting a step and deprecating the workflow are retirements and have no admin path \
         on any transport",
    ] {
        assert!(rule.contains(needle), "must say {needle:?}; got: {rule}");
    }
}

/// The refusal for a live `workflows` row the retirement did not reach sends
/// the caller to an admin of the owner group, never to `claims:admin`. The
/// admin gate runs first, so no request normally reaches it: read the source.
#[test]
fn the_row_left_behind_refusal_offers_no_admin_path() {
    let source = include_str!("../src/tools/workflows.rs");
    let body = source
        .split("async fn refuse_a_live_row_left_behind(")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("refuse_a_live_row_left_behind exists");
    assert!(
        body.contains("was not deprecated")
            && body.contains("Ask an admin of the workflow's owner"),
        "PREMISE: the slice holds the refusal: {body}"
    );
    for needle in ["claims:admin", "audited"] {
        assert!(!body.contains(needle), "must not offer {needle:?}: {body}");
    }
}

/// No retirement text offers `claims:admin` (operator ruling 99bf36ee): neither
/// the served description nor the reference section of `deprecate_workflow` and
/// `delete_step` names the scope, and each names the owner group's admin.
#[test]
fn no_retirement_text_offers_claims_admin() {
    let reference = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/architecture/mcp-tool-reference.md"
    ))
    .expect("the tool reference");
    for tool in ["deprecate_workflow", "delete_step"] {
        let section = reference
            .split(&format!("\n## {tool}\n"))
            .nth(1)
            .and_then(|rest| rest.split("\n## ").next())
            .unwrap_or_else(|| panic!("{tool} has a reference section"));
        for (what, text) in [
            ("description", description_of(tool)),
            ("reference", section.to_string()),
        ] {
            assert!(
                text.contains("live ADMIN"),
                "{tool}'s {what} names the arm that admits: {text}"
            );
            assert!(
                !text.contains("claims:admin"),
                "{tool}'s {what} must not offer claims:admin: {text}"
            );
        }
    }
}
