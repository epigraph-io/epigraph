//! The route layer's scope-check idioms (backlog 8dce2cfd).
//!
//! # Why this file exists
//!
//! A handler in `src/routes/` can check its scope three ways: a
//! `RequireScope*` extractor in its signature
//! (`crate::middleware::bearer`), an inline
//! `crate::middleware::scopes::check_scopes(..)` call, or an inline
//! `auth.has_scope(..)` test. The extractor is the standard: it rejects a
//! wrong-scope request with 403 before any body extractor runs (issue #128),
//! and the handler's signature shows its gate. A fourth spelling, the
//! route-layer `require_scope` middleware, was removed with no caller left.
//!
//! # What it checks
//!
//! * [`the_scope_module_offers_no_route_layer_middleware`] checks that
//!   `scopes.rs` defines no `require_scope` middleware, and that its module
//!   doc names the `RequireScope*` extractors rather than telling a reader to
//!   wrap route groups with a function that no longer exists.

use std::path::Path;

fn scopes_rs_raw() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/middleware/scopes.rs");
    std::fs::read_to_string(path).expect("read src/middleware/scopes.rs")
}

/// The module's `//!` doc block, read from RAW source (it is a comment, so a
/// stripped read would see nothing).
fn module_doc(raw: &str) -> String {
    raw.lines()
        .take_while(|l| l.trim_start().starts_with("//!") || l.trim().is_empty())
        .filter(|l| l.trim_start().starts_with("//!"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn the_scope_module_offers_no_route_layer_middleware() {
    let raw = scopes_rs_raw();
    assert!(
        !raw.contains("fn require_scope("),
        "src/middleware/scopes.rs defines `require_scope`, a route-layer scope \
         middleware. It had no caller, and the standard is a `RequireScope*` \
         extractor in the handler's signature (middleware/bearer.rs)."
    );
    let doc = module_doc(&raw);
    assert!(
        !doc.contains("`require_scope`"),
        "the scopes.rs module doc still tells a reader to use `require_scope`:\n{doc}"
    );
    assert!(
        doc.contains("RequireScope"),
        "the scopes.rs module doc must name the `RequireScope*` extractors as the \
         standard scope gate:\n{doc}"
    );
}
