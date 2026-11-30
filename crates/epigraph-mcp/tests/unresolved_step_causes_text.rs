//! Every text that explains an unresolved `step_index` names all THREE causes.
//!
//! Backlog 0f35c13b: `WorkflowRepository::plan_step_claim_ids` returns only
//! the plan prefix whose positions the reporter can PROVE, so a step the
//! reporter can read is also reported unresolved when its position cannot be
//! established: an ORDINAL step after a gap in the ordinals the reporter can
//! read, or an unordered step when the reporter reads no ordinal edge (nor,
//! for a plan written before the ordinal, a phase edge) of the plan. (An
//! unordered step after HIDDEN TRAILING ordinals is not one of these: it is
//! listed, on the wrong index; that resolution gap is backlog 6f634609 and
//! is not closed here.) The tool
//! description, the warning in the response, and the warning both transports
//! log named only "out of range" and "not visible", which sends a reporter who
//! CAN open the step looking for the wrong problem.
//!
//! The three causes stay deliberately indistinguishable (telling them apart
//! would disclose a step the reporter cannot read); only the list of
//! possibilities grows.
//!
//! Asserted against `EpiGraphMcpFull::all_tools_json()` (the schema
//! `tools/list` hands a client), `unresolved_steps_warning` (the response
//! warning both transports return) and `UNRESOLVED_STEPS_LOG` (the message both
//! transports log), plus a source check that both transports' `tracing::warn!`
//! calls log that constant rather than an inline copy of the old text.

use epigraph_mcp::tools::workflow_hierarchical::{unresolved_steps_warning, UNRESOLVED_STEPS_LOG};

/// The unprovable-position cause, as each text words it.
const POSITION_CAUSE: &str = "position in the plan cannot be established from the steps";

fn hierarchical_description() -> String {
    let tools = epigraph_mcp::EpiGraphMcpFull::all_tools_json();
    tools
        .as_array()
        .expect("all_tools_json returns an array")
        .iter()
        .find(|t| t["name"] == "report_hierarchical_outcome")
        .expect("report_hierarchical_outcome is registered")["description"]
        .as_str()
        .expect("report_hierarchical_outcome has a description")
        .to_string()
}

#[test]
fn the_tool_description_names_the_unprovable_position_cause() {
    let d = hierarchical_description();
    for needle in ["out of range", "not visible to you", POSITION_CAUSE] {
        assert!(
            d.contains(needle),
            "report_hierarchical_outcome's description must name {needle:?}; got: {d}"
        );
    }
    assert!(
        d.contains("the three causes are not told apart"),
        "the description must still say the causes are not told apart; got: {d}"
    );
}

#[test]
fn the_response_warning_names_the_unprovable_position_cause() {
    let w = unresolved_steps_warning(&[1]).expect("an unresolved index gets a warning");
    for needle in ["out of range", "not visible to you", POSITION_CAUSE] {
        assert!(
            w.contains(needle),
            "the warning must name {needle:?}; got: {w}"
        );
    }
}

#[test]
fn the_logged_warning_names_the_unprovable_position_cause() {
    for needle in [
        "out of range",
        "not visible to the reporter",
        POSITION_CAUSE,
    ] {
        assert!(
            UNRESOLVED_STEPS_LOG.contains(needle),
            "the logged warning must name {needle:?}; got: {UNRESOLVED_STEPS_LOG}"
        );
    }
}

/// The old two-cause log text, as each transport inlined it before the shared
/// constant. Only `UNRESOLVED_STEPS_LOG`'s own definition may carry it.
const INLINE_LOG_FRAGMENT: &str = "rows recorded with a NULL step_claim_id";

/// Where `UNRESOLVED_STEPS_LOG` and `unresolved_steps_warning` are defined:
/// the service crate, which both transports depend on (backlog c30363a8).
const DEFINITION: &str = "../epigraph-service/src/workflow_outcome.rs";

/// The two transports that log the constant: the MCP tool and the HTTP route.
const TRANSPORTS: &[&str] = &[
    "src/tools/workflow_hierarchical.rs",
    "../epigraph-api/src/routes/workflows.rs",
];

fn source(rel: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

#[test]
fn the_shared_constant_is_defined_once_in_the_service_crate() {
    let src = source(DEFINITION);
    assert!(
        src.contains("pub const UNRESOLVED_STEPS_LOG"),
        "{DEFINITION} must define UNRESOLVED_STEPS_LOG"
    );
    assert!(
        src.contains("pub fn unresolved_steps_warning"),
        "{DEFINITION} must define unresolved_steps_warning"
    );
    assert_eq!(
        src.matches(INLINE_LOG_FRAGMENT).count(),
        1,
        "{DEFINITION}: only the constant's own definition carries the log text"
    );
}

#[test]
fn both_transports_log_the_shared_constant_not_an_inline_copy() {
    for rel in TRANSPORTS {
        let src = source(rel);
        let inline = src.matches(INLINE_LOG_FRAGMENT).count();
        assert_eq!(
            inline, 0,
            "{rel}: the unresolved-step log text must come from UNRESOLVED_STEPS_LOG, \
             not an inline string ({inline} occurrence(s) of {INLINE_LOG_FRAGMENT:?})"
        );
        assert!(
            !src.contains("pub const UNRESOLVED_STEPS_LOG"),
            "{rel}: a transport must not define its own UNRESOLVED_STEPS_LOG"
        );
        // The constant must be what a `tracing::warn!` LOGS, not merely a name
        // the file mentions: the MCP tool file re-exports it (`pub use`), so a
        // bare `contains` would still pass after the warn's argument was
        // replaced by a reworded inline string.
        let logging_spans = warn_spans(&src)
            .into_iter()
            .filter(|span| span.contains("UNRESOLVED_STEPS_LOG"))
            .count();
        assert!(
            logging_spans >= 1,
            "{rel}: no tracing::warn!(...) call logs UNRESOLVED_STEPS_LOG; the unresolved-step \
             warning must log the shared constant"
        );
    }
}

/// The text of every `tracing::warn!(` call in `src`, from the macro name to
/// the first `);` after it. A macro argument list holds expressions, not
/// statements, so the first `);` closes the call.
fn warn_spans(src: &str) -> Vec<&str> {
    const OPEN: &str = "tracing::warn!(";
    src.match_indices(OPEN)
        .map(|(start, _)| {
            let rest = &src[start..];
            let end = rest.find(");").unwrap_or(rest.len());
            &rest[..end]
        })
        .collect()
}
