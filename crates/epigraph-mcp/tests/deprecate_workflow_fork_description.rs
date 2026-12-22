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
