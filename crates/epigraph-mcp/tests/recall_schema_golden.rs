//! The advertised input schemas of MCP `recall` and `recall_with_context`
//! are pinned byte for byte (backlog 6c79d2df, e4437f4d).
//!
//! Their parameter types moved from this crate into `epigraph_service::recall`
//! and are re-exported here. A tool's `inputSchema` is generated from the
//! type's derive (its name, doc comments and serde attributes), so a move
//! that renamed a type or lost a doc comment would change what every client
//! is told the tool takes. The golden files were written from the types as
//! they were before the move; regenerate them only for a deliberate schema
//! change, with `EPIGRAPH_UPDATE_GOLDEN=1`.

use std::path::PathBuf;

fn golden_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("golden")
        .join(name)
}

fn check(name: &str, schema: schemars::Schema) {
    let rendered = serde_json::to_string_pretty(&schema).expect("schema serializes") + "\n";
    let path = golden_path(name);
    if std::env::var_os("EPIGRAPH_UPDATE_GOLDEN").is_some() {
        std::fs::create_dir_all(path.parent().expect("golden dir")).expect("mkdir golden");
        std::fs::write(&path, &rendered).expect("write golden");
        return;
    }
    let golden = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    assert!(
        rendered == golden,
        "the advertised schema of {name} changed; diff it against {}:\n{rendered}",
        path.display()
    );
}

#[test]
fn recall_input_schema_is_unchanged() {
    check(
        "recall_params.schema.json",
        schemars::schema_for!(epigraph_mcp::types::RecallParams),
    );
}

#[test]
fn recall_with_context_input_schema_is_unchanged() {
    check(
        "recall_with_context_params.schema.json",
        schemars::schema_for!(epigraph_mcp::tools::recall::RecallWithContextParams),
    );
}
