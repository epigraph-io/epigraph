//! Source lint: a repo function that takes a `&Viewer` and runs SQL must
//! actually spend it.
//!
//! # Why this file exists — and why its absence was itself the defect
//!
//! `crates/epigraph-db/src/visibility.rs` cites this file three times as the
//! mechanism that stops the lint and the repo layer drifting to two spellings
//! of "this query is filtered". `repos/lineage.rs` cites it seven times,
//! `repos/claim.rs` twice ("visibility_lint.rs — which checks that a marker is
//! present, not where"), and `docs/tenancy/FINAL-PLAN.md` lists it as PR-06's
//! gate.
//!
//! **It did not exist.** That is the same defect PR-07's own commit message
//! indicts in acceptance criterion #1: a verification cited in prose, never
//! written. It is written here.
//!
//! # The gap it closes
//!
//! `Viewer::splice`'s missing-marker panic is the primary control, and it is
//! a good one — but it only fires if `splice` is CALLED. A repo function that
//! takes a `&Viewer`, never calls `splice`, and runs its own `sqlx::query` is
//! caught by nothing. That is exactly how `belief.rs::frame_claims_sorted`
//! evaded every control PR-06 shipped: it held a viewer, built its statement
//! with `format!`, and never spliced.
//!
//! `frame_claims_sorted` lived in the route layer, where
//! `crates/epigraph-api/tests/viewer_route_table_lint.rs` now watches for it.
//! This file is the repo-layer half of the same property.
//!
//! # What it checks
//!
//! For every `fn` under `crates/epigraph-db/src/repos/` whose parameter list
//! mentions `Viewer`: if the body runs SQL (`sqlx::query…`), the body must
//! contain at least one of
//!
//! * `.splice(` — the marker path,
//! * the literal `visibility = 'public'` — the static three-bind spelling the
//!   `sqlx::query!` macro sites use, which `visibility.rs`'s module doc names
//!   as the accepted equivalent (the macro needs a compile-time literal of
//!   fixed arity and so cannot be spliced), or
//! * a `VISIBILITY-EXEMPT:` comment carrying a reason.
//!
//! The third of those is a convention the repo layer already used in a dozen
//! places before this file existed — as a `-- VISIBILITY-EXEMPT:` line inside
//! the SQL literal. Nothing read it. An exemption convention with no ratchet
//! behind it is a comment style, not a control, so
//! [`the_exemption_set_is_exactly_what_was_reviewed`] pins the exact set.
//!
//! # What it checks since PR-13: WHICH fragment, not only that there is one
//!
//! `edges` has two owning groups as of migration 072, so it takes a different
//! predicate — [`epigraph_db::visibility::Viewer::edge_predicate_fragment`],
//! spelled `/* {EDGE_VISIBILITY:<alias>} */`. Every check above is satisfied by
//! an `edges` read that uses the SINGLE-OWNER predicate: it spends its viewer,
//! it contains `visibility = 'public'`, it calls `.splice(`. It just shows a
//! cross-group edge to a principal in only one of its two owning groups.
//!
//! [`every_edges_marker_uses_the_edge_spelling_and_no_others_do`] closes that
//! by resolving each marker's alias to the table it names and requiring the two
//! to agree — in both directions, since the edge fragment names a column no
//! other table has. It is a textual approximation of a SQL parser and is
//! calibrated by [`the_edge_marker_scanner_is_not_vacuous`], because a scanner
//! that resolved every alias to `None` would be silently vacuous.
//!
//! # What it deliberately does NOT check
//!
//! **Where** the marker sits. A marker in the wrong clause — inside a `LEFT
//! JOIN`'s ON versus its WHERE, say — is a semantic question this lint cannot
//! answer, and pretending otherwise would be the same over-claim that got the
//! previous citations into trouble. `repos/graph_view.rs::compound_neighbors`
//! carries a comment explaining its placement for that reason. What this lint
//! guarantees is the weaker but checkable property: **a viewer parameter is
//! never silently ignored**.
//!
//! It also cannot see a function that delegates its SQL to another function —
//! those have no `sqlx::query` in their own body and are correctly skipped,
//! because the callee is itself subject to this lint.
//!
//! # Since backlog ada8ee55: which statement, not only whether
//!
//! "The body spends its viewer" passes a fn that spends it on one statement
//! while another, the one whose rows it returns, runs without it.
//! [`REVIEWED_CALLS`] names every statement and repo call in a viewer-taking
//! repo fn that does not spend the viewer, with a reason class, as an exact
//! register: the per-call shape `epigraph-api/tests/viewer_spend_lint.rs`
//! gives the routes. The scanner (`viewer_calls/mod.rs`) is shared with
//! `epigraph-mcp/tests/tool_viewer_is_spent.rs`, which keeps the same register
//! for the MCP tools.

mod lint_text;
mod source_files;

use lint_text::spend_views;
use std::path::{Path, PathBuf};

/// Every viewer-taking repo function carrying a `VISIBILITY-EXEMPT:` marker,
/// as measured on **2026-09-02**.
///
/// The marker convention already existed in the tree — `claim.rs`, `edge.rs`,
/// `frame.rs`, `claim_theme.rs`, `mass_function.rs` and `triple.rs` all use it,
/// mostly as a `-- VISIBILITY-EXEMPT:` comment inside the SQL literal. What did
/// not exist was anything that READ it. An exemption convention with no ratchet
/// behind it is a comment style, not a control: nothing stopped a leak being
/// annotated rather than fixed.
///
/// Three categories, all reviewed:
///
/// * **Corpus-wide maintenance enumerators** — `find_claims_needing_embeddings`
///   and what it holds back (`claims_held_for_sealing`),
///   its per-space form `find_claims_missing`, `list_claim_ids`, `claim_theme`'s `assign_unthemed_batch`. A `Scoped`
///   viewer here is not safer, it is WRONG: the enumerator would silently skip
///   every other tenant's rows, leaving them unembedded or their beliefs stale
///   forever, and report success. A theme centroid computed per-viewer would
///   give each tenant a different value for the same row.
/// * **Corpus cardinality** — `triple.rs::index_counts`, three scalars used for
///   index health.
/// * **Write paths PR-16 owns** — `evidence.rs::delete`,
///   `semantic_link.rs::retract`.
///
/// The set is asserted exactly, not just counted, so a NEW exemption is a
/// visible diff naming the function. That matters more than the total: an
/// exemption appearing on a READ path is almost always a leak being annotated.
const EXPECTED_EXEMPTIONS: &[(&str, &str)] = &[
    // A WRITE through migration 371's definer on the caller's stamped
    // transaction, under a savepoint. The viewer it takes is for the ingest's
    // author record, which `IngestAuthorRepository::publicly_recorded_conn`
    // splices; only the link the definer wrote is returned.
    ("agent.rs", "link_conn"),
    ("claim.rs", "claims_held_for_sealing"),
    ("claim.rs", "find_claims_needing_embeddings"),
    // Its per-space form (backlog a05fa2ba): same population, same reason.
    ("claim_embedding.rs", "find_claims_missing"),
    ("claim_theme.rs", "assign_unthemed_batch"),
    // PR-09. `agents` is not in migration 062's `tier_a` array — it has
    // `profile_visibility` and `default_group_id`, no `owner_group_id` — so
    // there is nothing to filter on. Corpus cardinality, same category as
    // `triple.rs::index_counts`; one scalar leaves the function.
    ("corpus_stats.rs", "agent_count"),
    // Backlog e54da21d: the embedding audits per space, corpus-wide on a
    // maintenance connection. Counts per space leave the function.
    ("embedding_space.rs", "audit"),
    ("evidence.rs", "delete"),
    // Backlog 16f30831 (K9 import), WRITE paths on the caller's stamped
    // transaction. `import_claim_conn`'s reads (the identity's current holder
    // in the declared owner group; the written claim read back) only decide
    // the import they guard; `declare_conn`'s UPDATE is spliced on the
    // viewer's writable set. `import_edge_conn` splices the viewer into the
    // read of both ends; its exempt reads are the identity's records in the
    // declared owner group, the dedup probe of the edge writers between two
    // ends the viewer reads, and the written edge read back.
    // `import_paper_conn`'s is the identity's current holder in the declared
    // owner group.
    ("external_identity.rs", "declare_conn"),
    ("external_identity.rs", "import_claim_conn"),
    ("external_identity.rs", "import_edge_conn"),
    ("external_identity.rs", "import_paper_conn"),
    // A dedup probe inside a WRITE path, as `EdgeRepository::create_if_not_exists`'s:
    // whether the link about to get a belief entry repeats one that holds it. A
    // viewer-filtered answer would let one fact count twice. The one id it
    // returns is of an edge no narrower than the caller's own, and the
    // session's row security applies.
    ("link_repeat.rs", "counted_repeat_locked_conn"),
    ("mass_function.rs", "list_claim_ids"),
    ("semantic_link.rs", "retract"),
    ("triple.rs", "index_counts"),
];

/// The one spelling of an accepted exemption, kept next to the accepted
/// spellings of a filter so all of them are read together.
const EXEMPT_MARKER: &str = "VISIBILITY-EXEMPT:";

/// The three ways a body can legitimately spend its viewer.
///
/// `.splice(` is the READ marker path. `.splice_write(` is the WRITE marker path
/// (PR-16, delivered as 16b). `visibility = 'public'` is the leading disjunct of
/// the static three-bind form the four `sqlx::query!` macro sites use — those
/// cannot take a spliced literal, because the macro needs a compile-time literal
/// of fixed arity, so they carry the predicate verbatim.
///
/// # Why `.splice_write(` belongs here, and why this is not a weakening
///
/// This lint's rule is that a viewer-taking fn running SQL must be shown to put
/// a PREDICATE in the query — see the `group_bind()` paragraph below, which is
/// the whole reason the list names query text and mechanisms rather than
/// accessors. `Viewer::splice_write` is a predicate-installing mechanism by
/// exactly the same construction `Viewer::splice` is: it panics when its input
/// carries no `/* {WRITABLE:<alias>} */` marker, so it cannot return a string
/// that lacks a predicate. Without this entry the lint reports a CORRECTLY GATED
/// write as an unspent viewer — which it did, on
/// `evidence.rs::update_raw_content`, the first site converted — and the only
/// ways to silence it would be to annotate a gated function
/// `VISIBILITY-EXEMPT:` or to stop taking a `&Viewer`. Both are worse than the
/// false positive.
///
/// **THE LIMIT THIS ENTRY INHERITS, STATED PLAINLY.** These markers are matched
/// by a SUBSTRING SCAN OVER THE FUNCTION BODY. The scan establishes that a
/// predicate-installing mechanism was *called*; it does NOT establish that the
/// string it returned is the one that reaches `sqlx::query`. A body that splices
/// into an unused local and then executes a separately `format!`-built statement
/// passes this check — which is the `frame_claims_sorted` shape named below.
/// That limit is not new and `.splice_write(` does not widen it: `.splice(` has
/// always had it, and closing it would need data-flow analysis this lint does
/// not do. The write side is covered from the other direction by
/// `write_gate_lint.rs::UNGATED_REPO_WRITES`, which keys on the SQL TEXT of the
/// `UPDATE`/`DELETE` rather than on the call, so a spliced-but-unused local
/// leaves the real statement visible there.
///
/// **THE GRANULARITY CONSEQUENCE, WHICH IS A SEPARATE LIMIT.** The scan clears a
/// function whole. One `.splice_write(` anywhere in a body therefore spends the
/// viewer for EVERY statement in that body — so a repo fn that splices its
/// `UPDATE` and leaves an adjacent `SELECT` ungated is cleared HERE, by this
/// list, on the strength of the write it did gate. The substring limit above is
/// about whether the spliced string reaches `sqlx::query`; this one is about
/// which statements a single spent marker is allowed to speak for, and adding
/// `.splice_write(` widens the set of bodies in which the second limit can
/// bite. `write_gate_lint.rs::a_partially_converted_function_is_not_silently_cleared`
/// closes the mirror-image hole on the write side; nothing closes this one on
/// the read side today, and per-statement classification is the fix for both.
///
/// Note the two are NOT interchangeable, and nothing here suggests they are:
/// `splice` panics on a write marker and `splice_write` panics on a read one,
/// because they bind different arrays. This list records that both are
/// predicate-installing mechanisms, not that either fits anywhere.
///
/// **`group_bind()` / `bypass_bind()` / `writable_bind()` are deliberately NOT
/// on this list**, even though an earlier draft accepted the first two. Binding
/// a group array proves the caller supplied a parameter; it does not prove the
/// SQL has a predicate that reads it. A `frame_claims_sorted`-shaped fail-open —
/// `format!` the statement, omit the predicate, bind the array anyway — would
/// pass a lint keyed on the accessor and fail this one. Requiring the predicate
/// TEXT is what makes this check about the query rather than about the call.
const SPENT_MARKERS: &[&str] = &[".splice(", ".splice_write(", "visibility = 'public'"];

/// Does `body` spend its viewer?
///
/// Each marker is matched only where it can take effect, through
/// [`spend_views`]: a method-call marker (`.splice(`, `.splice_write(`) against
/// the body's CODE — Rust comments removed and string contents blanked — and
/// the SQL-text marker (`visibility = 'public'`) against its LIVE SQL — Rust
/// comments removed, string contents kept minus their own `--` / `/* */`
/// comments. So a commented-out call, a log line naming the method, and a
/// predicate commented out of the statement all fail to count.
///
/// Only the spend side is stripped. [`EXEMPT_MARKER`] is read from the raw body
/// here and in [`the_exemption_set_is_exactly_what_was_reviewed`]: the
/// convention is carried in comments by design, some of them Rust line comments
/// rather than in-SQL `--` ones, and stripping it would turn reviewed exemptions
/// into offenders. See `lint_text/mod.rs` for the full account.
fn spends_viewer(body: &str) -> bool {
    let (code, live_sql) = spend_views(body);
    SPENT_MARKERS.iter().any(|m| {
        let is_call = m.starts_with('.') && m.ends_with('(');
        let view = if is_call { &code } else { &live_sql };
        view.contains(m)
    })
}

/// Viewer-taking repo fns whose agent-identity statement is filtered by
/// migration 309's `epigraph_agent_disclosure` on the caller's STAMPED
/// session rather than by a predicate over the viewer's binds, as
/// `(file, fn)`: an exact register, not a marker any fn may cite.
///
/// The disclosure rule (spec 2026-11-24-human-identity-visibility-design.md,
/// section 6) reads the session settings `read_as` / `begin_as` stamp from
/// the caller's viewer; an application-callable form taking the audience as
/// binds would be a membership oracle, so it is maintenance-only, and these
/// statements cannot spell the predicate over `$N` binds. A fn here passes
/// the spend check only while its body carries the disclosure call
/// ([`spends_through_disclosure`]) AND it is registered, so a new site is a
/// visible diff, and a registered site that drops the call fails.
const DISCLOSURE_SITES: &[(&str, &str)] = &[("agent_lookup.rs", "cards_inner")];

/// The spellings of the disclosure call: the SQL function, or the Rust helper
/// that writes its lateral.
const DISCLOSURE_CALL_MARKERS: &[&str] = &["epigraph_agent_disclosure(", "disclosure_lateral_sql("];

fn spends_through_disclosure(f: &ViewerFn) -> bool {
    let (code, live_sql) = spend_views(&f.body);
    DISCLOSURE_SITES
        .iter()
        .any(|(file, name)| f.file == *file && f.name == *name)
        && DISCLOSURE_CALL_MARKERS
            .iter()
            .any(|m| live_sql.contains(m) || code.contains(m))
}

/// The disclosure register is exactly the viewer-taking fns that rely on it:
/// each registered fn carries the call and spends its viewer no other way.
#[test]
fn the_disclosure_register_is_exactly_the_sites_that_rely_on_it() {
    let fns = viewer_taking_fns();
    let mut relying: Vec<(String, String)> = fns
        .iter()
        .filter(|f| {
            (f.body.contains("sqlx::query") || f.body.contains("sqlx::raw_sql"))
                && !spends_viewer(&f.body)
                && !f.body.contains(EXEMPT_MARKER)
                && spends_through_disclosure(f)
        })
        .map(|f| (f.file.clone(), f.name.clone()))
        .collect();
    relying.sort();
    let mut want: Vec<(String, String)> = DISCLOSURE_SITES
        .iter()
        .map(|(f, n)| ((*f).to_string(), (*n).to_string()))
        .collect();
    want.sort();
    assert_eq!(
        relying, want,
        "DISCLOSURE_SITES must name exactly the viewer-taking fns whose only spend is the \
         stamped disclosure call"
    );
}

/// One line per viewer-taking fn that runs SQL, does not spend its viewer and
/// carries no [`EXEMPT_MARKER`] — the verdict
/// [`every_viewer_taking_repo_fn_that_runs_sql_spends_the_viewer`] asserts empty.
fn unspent_offenders(fns: &[ViewerFn]) -> Vec<String> {
    let mut offenders = Vec::new();
    for f in fns {
        if !f.body.contains("sqlx::query") && !f.body.contains("sqlx::raw_sql") {
            // Delegating wrapper: the callee is subject to this same lint.
            continue;
        }
        let spends = spends_viewer(&f.body) || spends_through_disclosure(f);
        let exempt = f.body.contains(EXEMPT_MARKER);
        if !spends && !exempt {
            offenders.push(format!("  {}:{} — {}", f.file, f.line, f.name));
        }
    }
    offenders
}

fn repos_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src/repos")
}

fn repo_files() -> Vec<(String, String)> {
    // Recursive, keyed by `source_files::module_key`: a split module's files
    // (`claim/*.rs`) are scanned under its registered name (`claim.rs`).
    let mut out = source_files::repo_sources();
    out.sort();
    assert!(
        out.len() > 30,
        "expected the repos directory to hold the whole SQL surface, found {} \
         files — the lint is probably looking in the wrong place and would pass \
         vacuously",
        out.len()
    );
    out
}

/// The balanced region starting at `src[start]`, which must be `open`.
///
/// Skips string literals (normal and raw) and line comments, so braces or
/// parens inside SQL text cannot unbalance the count.
fn balanced(src: &str, start: usize, open: u8, close: u8) -> &str {
    let b = src.as_bytes();
    debug_assert_eq!(b[start], open);
    let n = src.len();
    let mut j = start;
    let mut depth = 0usize;
    while j < n {
        if b[j] == b'r' && j + 1 < n && (b[j + 1] == b'#' || b[j + 1] == b'"') {
            let mut k = j + 1;
            let mut hashes = 0usize;
            while k < n && b[k] == b'#' {
                hashes += 1;
                k += 1;
            }
            if k < n && b[k] == b'"' {
                let mut term = String::from('"');
                for _ in 0..hashes {
                    term.push('#');
                }
                j = match src[k + 1..].find(&term) {
                    Some(e) => k + 1 + e + term.len(),
                    None => n,
                };
                continue;
            }
        }
        match b[j] {
            b'"' => {
                let mut k = j + 1;
                while k < n {
                    if b[k] == b'\\' {
                        k += 2;
                        continue;
                    }
                    if b[k] == b'"' {
                        break;
                    }
                    k += 1;
                }
                j = k + 1;
                continue;
            }
            b'\'' if j + 2 < n && b[j + 2] == b'\'' => {
                // A char literal such as `'{'`. Skip it wholesale so its
                // contents cannot move the depth.
                j += 3;
                continue;
            }
            b'/' if j + 1 < n && b[j + 1] == b'/' => {
                j = src[j..].find('\n').map_or(n, |e| j + e + 1);
                continue;
            }
            c if c == open => depth += 1,
            c if c == close => {
                depth -= 1;
                if depth == 0 {
                    let mut e = j + 1;
                    while e < n && !src.is_char_boundary(e) {
                        e += 1;
                    }
                    return &src[start..e];
                }
            }
            _ => {}
        }
        j += 1;
    }
    &src[start..]
}

struct ViewerFn {
    file: String,
    line: usize,
    name: String,
    /// The generic parameter list between the name and `(`, empty when there is
    /// none. Captured separately from [`Self::params`] because a bound written
    /// `fn f<'e, E: sqlx::PgExecutor<'e>>(executor: E, …)` puts the executor
    /// TYPE here and only the binding `executor: E` in the parameter list, so a
    /// check keyed on `params` alone cannot see it.
    generics: String,
    params: String,
    body: String,
}

/// Every `fn` under `src/repos/` whose parameter list mentions `Viewer`.
fn viewer_taking_fns() -> Vec<ViewerFn> {
    repo_files()
        .into_iter()
        .flat_map(|(file, src)| viewer_taking_fns_in(&file, &src))
        .collect()
}

/// [`viewer_taking_fns`] over ONE source string. The selector lives here and
/// only here, so a synthetic fixture is selected by exactly the rule the real
/// scan uses.
fn viewer_taking_fns_in(file: &str, src: &str) -> Vec<ViewerFn> {
    repo_fns_in(file, src)
        .into_iter()
        .filter(|f| f.params.contains("Viewer"))
        .collect()
}

/// Every `fn` under `src/repos/`, with its parameter list and body.
fn repo_fns() -> Vec<ViewerFn> {
    repo_files()
        .into_iter()
        .flat_map(|(file, src)| repo_fns_in(&file, &src))
        .collect()
}

/// [`repo_fns`] over ONE source string, so the verdicts can be exercised on
/// synthetic sources that do not exist under `src/repos/`.
fn repo_fns_in(file: &str, src: &str) -> Vec<ViewerFn> {
    let mut out = Vec::new();
    let mut from = 0usize;
    while let Some(rel) = src[from..].find("fn ") {
        let at = from + rel;
        from = at + 3;

        // `fn` must be a whole token.
        if at > 0 {
            let prev = src.as_bytes()[at - 1];
            if prev.is_ascii_alphanumeric() || prev == b'_' {
                continue;
            }
        }

        let after = &src[at + 3..];
        let name_end = after
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .unwrap_or(after.len());
        if name_end == 0 {
            continue;
        }
        let name = after[..name_end].to_string();

        // Skip an optional generic list, then require the parameter list.
        let mut cursor = at + 3 + name_end;
        let rest = src[cursor..].trim_start();
        let mut generics = String::new();
        if rest.starts_with('<') {
            let lt = src[cursor..].find('<').expect("just matched") + cursor;
            let g = balanced(src, lt, b'<', b'>');
            cursor = lt + g.len();
            generics = g.to_string();
        }
        let Some(paren_rel) = src[cursor..].find('(') else {
            continue;
        };
        let paren = cursor + paren_rel;
        // Anything other than whitespace between the name and `(` means
        // this is not a declaration we can read.
        if !src[cursor..paren].trim().is_empty() {
            continue;
        }
        let params = balanced(src, paren, b'(', b')');
        let Some(brace_rel) = src[paren + params.len()..].find('{') else {
            continue;
        };
        let brace = paren + params.len() + brace_rel;
        let body = balanced(src, brace, b'{', b'}').to_string();

        out.push(ViewerFn {
            file: file.to_string(),
            line: src[..at].matches('\n').count() + 1,
            name,
            generics,
            params: params.to_string(),
            body,
        });
    }
    out
}

/// A viewer parameter must never be silently ignored by a function that runs
/// SQL.
#[test]
fn every_viewer_taking_repo_fn_that_runs_sql_spends_the_viewer() {
    let fns = viewer_taking_fns();
    assert!(
        fns.len() > 100,
        "found only {} viewer-taking repo fns — PR-06 converted ~190, so the \
         scanner is not matching declarations and this lint would pass \
         vacuously",
        fns.len()
    );

    let offenders = unspent_offenders(&fns);

    assert!(
        offenders.is_empty(),
        "\n\nThese repo functions take a `&Viewer`, run SQL, and never spend \
         it:\n{}\n\n\
         A read that accepts read authority and ignores it is a fail-open that \
         compiles, passes every \"a stranger cannot read\" test (it returns \
         MORE, not less), and is invisible in a diff. `Viewer::splice`'s \
         missing-marker panic cannot catch this class, because it only fires \
         when `splice` is called at all — which is precisely how \
         `belief.rs::frame_claims_sorted` leaked.\n\n\
         Fix: add `/* {{VISIBILITY:<alias>}} */` to the SQL and wrap it in \
         `viewer.splice(..)`; or, at a `sqlx::query!` macro site, write the \
         static form `AND ($N::bool OR visibility = 'public' OR owner_group_id \
         = ANY($M::uuid[]))` and bind `viewer.bypass_bind()` / \
         `viewer.group_bind()`. If the function is a write path PR-16 owns, add \
         a `{EXEMPT_MARKER}` comment WITH A REASON and raise the count in \
         EXPECTED_EXEMPTIONS.\n",
        offenders.join("\n")
    );
}

/// A spend marker counts only where it is CODE, never where it is prose.
///
/// The fixtures are synthetic source strings run through the same selector and
/// the same verdict as the real scan, so this test cannot be satisfied by
/// editing `src/repos/`.
#[test]
fn spend_markers_count_only_in_code_not_in_comments() {
    let viewer_fns = |src: &str| viewer_taking_fns_in("synthetic.rs", src);

    // 1. All three markers present only in comments (line, block, doc): the
    //    SQL runs with no predicate, so the function must be reported.
    let commented = r#"
        pub async fn titles(pool: &PgPool, viewer: &Viewer) -> Result<Vec<String>, DbError> {
            // let sql = viewer.splice("SELECT c.content FROM claims c WHERE /* {VISIBILITY:c} */", 1);
            // or viewer.splice_write(..) once this becomes a write
            /* previously: AND (c.visibility = 'public' OR ...) */
            /// TODO restore viewer.splice( here
            let rows = sqlx::query_scalar("SELECT content FROM claims")
                .fetch_all(pool)
                .await?;
            Ok(rows)
        }
    "#;
    let fns = viewer_fns(commented);
    assert_eq!(fns.len(), 1, "the fixture must be selected: {}", fns.len());
    let offenders = unspent_offenders(&fns);
    assert_eq!(
        offenders.len(),
        1,
        "a viewer-taking fn whose only spend-marker text is inside comments \
         runs its SQL unfiltered and must be reported, got {offenders:?}"
    );
    assert!(offenders[0].contains("titles"), "{}", offenders[0]);

    // 2. Real `.splice(` and `.splice_write(` calls spend the viewer.
    for call in ["splice", "splice_write"] {
        let src = format!(
            r#"
            pub async fn titles(pool: &PgPool, viewer: &Viewer) -> Result<u64, DbError> {{
                let sql = viewer.{call}("UPDATE claims AS c SET x = 1 WHERE c.id = $1", 2);
                Ok(sqlx::query(&sql).execute(pool).await?.rows_affected())
            }}
        "#
        );
        assert!(
            unspent_offenders(&viewer_fns(&src)).is_empty(),
            "a real `.{call}(` call must count as spending the viewer"
        );
    }

    // 3. The static three-bind predicate lives INSIDE the SQL string literal,
    //    so string contents must stay visible to the spend check.
    let three_bind = r#"
        pub async fn titles(pool: &PgPool, viewer: &Viewer) -> Result<Vec<String>, DbError> {
            let rows = sqlx::query_scalar!(
                "SELECT c.content FROM claims c WHERE ($1::bool OR c.visibility = 'public' OR c.owner_group_id = ANY($2::uuid[]))",
                viewer.bypass_bind(),
                &viewer.group_bind()
            )
            .fetch_all(pool)
            .await?;
            Ok(rows)
        }
    "#;
    assert!(
        unspent_offenders(&viewer_fns(three_bind)).is_empty(),
        "the static three-bind predicate inside a SQL literal must count as \
         spending the viewer"
    );

    // 4. `VISIBILITY-EXEMPT:` is a comment convention by design — in-SQL
    //    `--` and Rust `//` alike. Both must still exempt.
    for marker in [
        "// VISIBILITY-EXEMPT: corpus-cardinality scalar.\n",
        "let _ = \"-- VISIBILITY-EXEMPT: corpus-cardinality scalar.\";\n",
    ] {
        let src = format!(
            r#"
            pub async fn corpus_size(pool: &PgPool, viewer: &Viewer) -> Result<i64, DbError> {{
                {marker}
                Ok(sqlx::query_scalar("SELECT COUNT(*) FROM claims").fetch_one(pool).await?)
            }}
        "#
        );
        assert!(
            unspent_offenders(&viewer_fns(&src)).is_empty(),
            "an exemption written as {marker:?} must still exempt the function"
        );
    }
}

/// A synthetic viewer-taking repo function whose body is `body`, for the
/// SQL-text spend fixtures below.
fn viewer_fn_fixture(body: &str) -> String {
    format!(
        "
        pub async fn titles(pool: &PgPool, viewer: &Viewer) -> Result<Vec<String>, DbError> {{
            {body}
        }}
    "
    )
}

/// The verdict for one synthetic function: is it reported as unspent?
fn fixture_is_unspent(body: &str) -> bool {
    let fns = viewer_taking_fns_in("synthetic.rs", &viewer_fn_fixture(body));
    assert_eq!(fns.len(), 1, "the fixture must be selected: {}", fns.len());
    unspent_offenders(&fns).len() == 1
}

/// `visibility = 'public'` commented out INSIDE the SQL text with `--` is not a
/// predicate the database evaluates, so it must not spend the viewer.
#[test]
fn a_predicate_inside_an_sql_line_comment_does_not_spend() {
    assert!(
        fixture_is_unspent(
            r#"Ok(sqlx::query_scalar("SELECT c.content FROM claims c WHERE c.id = $1 -- AND ($2::bool OR c.visibility = 'public' OR c.owner_group_id = ANY($3::uuid[]))").fetch_all(pool).await?)"#
        ),
        "a three-bind predicate after an in-SQL `--` is commented out of the \
         statement and must not count as spending the viewer"
    );
}

/// The same for an in-SQL `/* */` comment.
#[test]
fn a_predicate_inside_an_sql_block_comment_does_not_spend() {
    assert!(
        fixture_is_unspent(
            r#"Ok(sqlx::query_scalar("SELECT c.content FROM claims c /* WHERE c.visibility = 'public' */").fetch_all(pool).await?)"#
        ),
        "a predicate inside an in-SQL `/* */` comment must not count as \
         spending the viewer"
    );
}

/// `.splice(` / `.splice_write(` are METHOD CALLS: written inside a string
/// literal (a log line, an error message) they call nothing.
#[test]
fn a_splice_call_named_only_inside_a_string_does_not_spend() {
    for call in ["splice", "splice_write"] {
        let body = format!(
            r#"tracing::debug!("not yet routed through viewer.{call}( here");
            Ok(sqlx::query_scalar("SELECT c.content FROM claims c").fetch_all(pool).await?)"#
        );
        assert!(
            fixture_is_unspent(&body),
            "`.{call}(` inside a string literal is not a call and must not \
             count as spending the viewer"
        );
    }
}

/// The over-strip guard for the two tests above: an in-SQL `--` comment ends at
/// the end of ITS line, so a live predicate on the next line of the same
/// literal — a real newline or a `\n` escape — still spends the viewer.
#[test]
fn an_sql_comment_does_not_hide_a_live_predicate_on_a_later_line() {
    let multi_line = r#"Ok(sqlx::query_scalar(
                "SELECT c.content FROM claims c
                 -- visibility: the static three-bind form
                 WHERE ($1::bool OR c.visibility = 'public' OR c.owner_group_id = ANY($2::uuid[]))",
            ).fetch_all(pool).await?)"#;
    assert!(
        !fixture_is_unspent(multi_line),
        "a `--` line must not hide the live predicate on the next line"
    );

    let escaped = r#"Ok(sqlx::query_scalar("SELECT c.content FROM claims c -- read path\n WHERE ($1::bool OR c.visibility = 'public' OR c.owner_group_id = ANY($2::uuid[]))").fetch_all(pool).await?)"#;
    assert!(
        !fixture_is_unspent(escaped),
        "a `\\n` escape ends an in-SQL `--` comment like a real newline does"
    );

    let after_block = r#"Ok(sqlx::query_scalar("SELECT c.content FROM claims c /* read path */ WHERE ($1::bool OR c.visibility = 'public' OR c.owner_group_id = ANY($2::uuid[]))").fetch_all(pool).await?)"#;
    assert!(
        !fixture_is_unspent(after_block),
        "an in-SQL `/* */` comment must not hide the predicate after it"
    );

    let char_quote = r#"let _q = '"';
            Ok(sqlx::query_scalar("SELECT c.content FROM claims c WHERE ($1::bool OR c.visibility = 'public' OR c.owner_group_id = ANY($2::uuid[]))").fetch_all(pool).await?)"#;
    assert!(
        !fixture_is_unspent(char_quote),
        "a `'\"'` char literal must not desynchronise the string state"
    );
}

/// The exemption list is a ratchet, not a category.
///
/// Without this, `VISIBILITY-EXEMPT:` would be a comment anyone can type to
/// silence the lint above. Asserting the exact set makes every new exemption a
/// visible diff in review.
#[test]
fn the_exemption_set_is_exactly_what_was_reviewed() {
    let mut actual: Vec<(String, String)> = viewer_taking_fns()
        .into_iter()
        .filter(|f| f.body.contains(EXEMPT_MARKER))
        .map(|f| (f.file, f.name))
        .collect();
    actual.sort();

    let mut want: Vec<(String, String)> = EXPECTED_EXEMPTIONS
        .iter()
        .map(|(f, n)| ((*f).to_string(), (*n).to_string()))
        .collect();
    want.sort();

    assert_eq!(
        actual, want,
        "\n\nThe `{EXEMPT_MARKER}` set changed. Every current entry is either a \
         corpus-wide maintenance enumerator (where a Scoped viewer would be \
         WRONG, not safer), a corpus-cardinality scalar, or a write path PR-16 \
         owns. A new exemption on a READ path is almost certainly a leak being \
         annotated rather than fixed.\n"
    );
}

/// Repo functions that take a `&mut PgConnection` and NO `Viewer`, each with
/// the reason. Asserted as an exact set, in both directions, by
/// [`every_conn_taking_repo_fn_takes_a_viewer_or_is_exempt`].
///
/// Keyed on `(file, fn)` the same way [`EXPECTED_EXEMPTIONS`] is, so a new
/// entry is a visible diff naming the function.
///
/// # The last eleven entries arrived with a selector change, not a tree change
///
/// The block at the end of this array, under its own banner comment, is the
/// register the widened selector produced. Those eleven functions were in the
/// tree before and are unchanged by it; what changed is that the lint can now
/// see them. Read them as a first review, not as a regression — and read the
/// count `43 → 54` the same way.
const CONN_WITHOUT_VIEWER: &[(&str, &str, &str)] = &[
    (
        "admin_cascade.rs",
        "record_operator_move",
        "INSERT INTO `security_events` through `record`, twice: that one batch of an operator \
         command moved claims, naming the command and no claim, and the claims whose belief is \
         to follow, with the `truth_value` of those that show it, in a row only the maintenance \
         connection reads (migration 514). Maintenance connection only.",
    ),
    (
        "admin_cascade.rs",
        "unfollowed_feeders",
        "READ of `mass_functions`, `edges`, `security_events` and `privatization_audit`: which of \
         the edges into the given claims come from a claim whose refold after a widening act is \
         still to come. Maintenance connection only (the operator CLI and the replay), to derive \
         those edges' masses anew; it returns pairs of claim ids and no content.",
    ),
    (
        "admin_cascade.rs",
        "unfollowed_feeders_if_defined",
        "READ of the catalog (is migration 555's function there), then `unfollowed_feeders` \
         above; empty without the function. Maintenance connection only (the operator CLI and \
         the replay).",
    ),
    (
        "run.rs",
        "create_conn",
        "WRITE: one `experiments` INSERT and its `provenance_log` row on the caller's stamped \
         transaction, admitted by `experiments_tenancy`'s WITH CHECK (backlog 4e639884). When the \
         owner group already uses the idempotency key it reads back that run's id and whether the \
         request is the same one, under the same row policy.",
    ),
    (
        "run.rs",
        "revise_conn",
        "WRITE: one run by primary key, read FOR UPDATE and updated on the caller's stamped \
         transaction, with its `provenance_log` row (backlog 4e639884). `experiments_tenancy` \
         decides both halves: a run the session does not read is `None`.",
    ),
    (
        "run.rs",
        "seal",
        "No table read or written: `SELECT ($1::jsonb)::text` renders the caller's own record \
         as the database will, for its digest.",
    ),
    (
        "run.rs",
        "append",
        "WRITE: the `provenance_log` row of a revision this transaction just stored; it returns \
         nothing.",
    ),
    (
        "edge_signature.rs",
        "signer_keys_conn",
        "READ of one agent's `agent_keys` rows and `agents.public_key`: public verification \
         material without tenancy columns, for an edge or a revision read through the viewer.",
    ),
    (
        "analysis.rs",
        "persist_bundle",
        "INSERTs one `analyses` row and its `concludes` and `interpreted_by` edges, and returns \
         the ids it wrote. It reads nothing. Its one caller, `create_analysis`, reads every \
         concluded claim through the viewer first and passes the transaction `AppState::write_as` \
         stamped, whose policies decide what may be written (migration 472).",
    ),
    (
        "claim_theme.rs",
        "recompute_centroids",
        "Averages EVERY embedded member into the one centroid all readers of a theme share \
         (backlog ea506ff9): a Viewer filter would store a partial centroid and count. The body \
         refuses a session that is not privileged. Returns theme ids, labels and counts.",
    ),
    (
        "claim_theme.rs",
        "preview_recompute_centroids",
        "The read-only preview of `recompute_centroids`: theme ids, labels and member counts, \
         behind the same refusal of a session that is not privileged.",
    ),
    (
        "claim_theme.rs",
        "seal_emptied_themes",
        "Classifies `claim_themes` rows (no tenancy columns) by whether ANY member has an \
         embedding, and returns theme ids only. A Viewer filter would fail unsafe: a theme whose \
         embedded members the caller cannot see would be listed for retirement. The body refuses \
         a session that is not privileged instead, so it always reads the whole corpus.",
    ),
    (
        "claim_theme.rs",
        "existing_split_parts",
        "READ of `claim_themes` ids only (no tenancy columns): which of the ids a theme-cap \
         split's manifest names exist. It returns a subset of the ids it was given, no label, \
         no count and nothing of any claim.",
    ),
    (
        "claim_theme.rs",
        "split_parts_without_newer_run",
        "READ of `claim_themes`, `graph_cluster_runs` and `graph_neighborhoods` (no tenancy \
         columns): the ids, parent ids and creation times of the themes a split made that no \
         newer Louvain run has grouped. `claims` is only asked whether a theme holds any claim \
         the run would place, on the nightly's maintenance connection. No label, no count and \
         nothing of any claim.",
    ),
    (
        "job.rs",
        "insert_unless_pending_of_type",
        "INSERT into `jobs` unless one of its type is pending. `jobs` has no visibility or \
         owner_group_id column; migration 119's `jobs_app` policy refuses an application \
         session's INSERT. It took a pool until the Atlas nightly needed it on its one \
         connection (backlog 30633061).",
    ),
    (
        "hypothesis.rs",
        "bind_frame_conn",
        "WRITE: one `claim_frames` INSERT, ON CONFLICT DO NOTHING, for a hypothesis that \
         `epigraph_engine::hypothesis_loop` just created or passed `promotion_standing_of` for, on \
         the caller's transaction: the row takes its claim's tenancy and the table's WITH CHECK \
         admits only a writer of that group. It returns nothing.",
    ),
    (
        "resolution.rs",
        "begin",
        "`SELECT .. FROM public.epigraph_resolution_begin(..)` (migration 471). The read control is \
         inside the definer, from the session GUCs a Viewer is stamped from: each claim the caller \
         names must be public or in `epigraph_session_groups()` (else 'challenge not found', as for \
         a random id), and a decision the session cannot read is left out without naming it. \
         Needs the stamped transaction of `ScopedPool::begin_as`.",
    ),
    (
        "resolution.rs",
        "record",
        "`SELECT public.epigraph_resolution_record(..)` (migration 471): a WRITE that returns \
         nothing. The definer runs `begin`'s checks again before it writes, so there is no FROM \
         and no marker to fill.",
    ),
    (
        "candidate_state.rs",
        "arm_candidate_writes",
        "No table read or write: one `set_config` of the transaction-local \
         `epigraph.candidate_writes` setting (migration 417, backlog d24e7189), which makes \
         the transaction's later claim and edge INSERTs candidates. It returns no row, and \
         it only weakens a write the caller's own viewer already bounds, so there is no \
         audience for a viewer to bound.",
    ),
    (
        "candidate_state.rs",
        "disarm_candidate_writes",
        "No table read or write: one `set_config` putting `arm_candidate_writes`' \
         transaction-local setting back to its default, so the transaction's later INSERTs \
         are ordinary writes, each bounded by its own writer's viewer. It returns no row.",
    ),
    (
        "edge.rs",
        "lock_in_force",
        "`is_in_force` on the row held FOR SHARE: READ of one `edges` row by primary key, \
         returning only whether it is in force. Its caller is the DS edge-factor wire, about \
         to store that edge's BBA; `edges_tenancy` on the stamped connection backstops the \
         read, and its UPDATE arm the lock.",
    ),
    (
        "edge.rs",
        "lock_targets_in_force",
        "`lock_in_force` over a list of edges, returning the id and the target of each one in \
         force. Its caller is the supersede cascade, about to count those links on the claims \
         they point at, on the privileged maintenance connection.",
    ),
    (
        "edge.rs",
        "reaches_in_force_conn",
        "READ of `edges` only, returning one boolean: whether one node reaches another along \
         in-force edges of the named relationships (backlog 41d7b27a, the cycle guard for \
         MCP `link_hierarchical`'s `invokes` / `executes` / `depends_on`). It returns no row. \
         The walk is migration 254's SECURITY DEFINER `epigraph_edges_reach` (backlog \
         7149132e): the integrity property is graph-wide, so it must see edges the viewer \
         cannot, and a viewer would be the wrong bound. Its caller asks it only about two \
         endpoints it has just read as the viewer, and refuses naming only those two; the \
         definer walks only the three workflow-reference relationships.",
    ),
    (
        "declared_edge.rs",
        "fetch",
        "READ of `edges` and its endpoints' groups by edge id, for the acts that put a recorded \
         edge back (un-mark, the operator reversals), on their maintenance connection: the \
         group a declaration names may be one the caller cannot read, and it decides only how \
         private the edge stays.",
    ),
    (
        "declared_edge.rs",
        "lock_touching",
        "Row locks on the declared `edges` of given nodes, for the acts that then write them (the \
         privatization re-meet, `reown-reverse`), on their maintenance connection. It returns no \
         row.",
    ),
    (
        "admin_act.rs",
        "get",
        "READ of one `pending_admin_acts` row by id for the maintenance CLI (migration 130): an \
         authority record about a principal (its proposer and confirmation), no `visibility` / \
         `owner_group_id`; 130's FORCEd policy shows an application connection no row at all.",
    ),
    (
        "admin_act_ceremony.rs",
        "propose",
        "WRITE through migration 130's PRINCIPAL-BOUND, elevation-gated app-callable definer \
         `epigraph_propose_admin_act` (EL-12b), called only by `ScopedPool::propose_admin_act` on \
         a transaction STAMPED with the proposer's viewer: the definer refuses an unelevated \
         connection (ELV07) and takes the proposer, elevation and assignment from the stamped \
         session. An act is an authority record about a principal, not a corpus row; the \
         viewer is spent on the stamp.",
    ),
    (
        "admin_act_ceremony.rs",
        "list_mine",
        "READ through migration 131's principal-bound app-callable definer \
         `epigraph_admin_acts_of_principal` on the requester's STAMPED connection: only the \
         stamped principal's own acts (no caller-supplied id), no ceremony state or evidence. \
         Authority records about the requester, not corpus rows; the viewer is spent on the \
         stamp.",
    ),
    (
        "admin_act_ceremony.rs",
        "live_act",
        "READ of ONE act by id through 130's app-callable definer `epigraph_act_for_ceremony`, \
         for the anonymous confirmation page (EL-12b): only while the act is live, and it \
         enumerates nothing. An authority record, not a corpus row, and the page has no \
         principal a Viewer could carry.",
    ),
    (
        "admin_act_ceremony.rs",
        "passkeys",
        "READ through 130's app-callable definer `epigraph_passkeys_for_act`: the act PROPOSER's \
         live passkeys (the ceremony's allowCredentials and verifying keys), only while the act \
         is live, never anyone else's. Authentication records, not corpus rows.",
    ),
    (
        "admin_act_ceremony.rs",
        "store_challenge",
        "WRITE through 130's app-callable definer `epigraph_set_admin_act_challenge` (the \
         confirmation state of one live act, by id); the table's guard refuses a non-live act. \
         Nothing for a viewer to filter.",
    ),
    (
        "admin_act_ceremony.rs",
        "confirm",
        "WRITE through 130's app-callable definer `epigraph_confirm_admin_act`: an assertion over \
         one live, started act, confirmed or RETURNED as an audited refusal. Every rule (only a \
         live passkey of the proposer, the counter, the backup flag, the proposer's assignment) \
         is the definer's and the table's; nothing for a viewer to filter.",
    ),
    (
        "admin_scope_enforcement.rs",
        "state",
        "READ of migration 128's one-row admin-scope switch (`admin_scope_enforcement`) for the \
         maintenance CLI's report: control state with no `visibility` / `owner_group_id`, the \
         same row for every caller; nothing for a viewer to filter.",
    ),
    (
        "admin_scope_enforcement.rs",
        "set",
        "WRITE through migration 128's maintenance-only definer \
         `epigraph_set_admin_scope_enforcement` (arm or disarm the admin-scope switch, with a \
         reason): one control row, no tenancy columns; the definer refuses every login but the \
         maintenance role (ADS02) and the table's own trigger audits the change.",
    ),
    (
        "belief_recompute_queue.rs",
        "take_next",
        "READ and row lock of `belief_recompute_queue` (migration 386, backlog d67397eb) for the \
         maintenance drain `recompute_claim_belief --from-queue` only: a work queue of claim ids \
         with no `visibility` / `owner_group_id`, on which the application role holds no \
         privilege at all (an application connection gets 42501), so there is no viewer to \
         filter by. It returns one queued claim id and its queue row ids, never a claim's content.",
    ),
    (
        "belief_recompute_queue.rs",
        "lock_claim_nowait",
        "Row lock of ONE `claims` row by id (`SELECT id ... FOR UPDATE NOWAIT`, migration 386's \
         drain) on the MAINTENANCE connection only, before that claim's belief cache is refolded \
         with the bypass viewer: it returns only whether the id exists and whether the lock was \
         free, never a column of the claim. The id comes from `belief_recompute_queue`, which \
         no application session can read.",
    ),
    (
        "belief_recompute_queue.rs",
        "lock_claim_rows",
        "READ and row lock of `belief_recompute_queue` (migration 386) for the maintenance \
         drain only, after it holds the claim's lock: the same work queue as `take_next`, with \
         no `visibility` / `owner_group_id` and no application privilege, so there is no viewer \
         to filter by. It returns one claim's queue row ids, never a claim's content.",
    ),
    (
        "belief_recompute_queue.rs",
        "dequeue",
        "DELETE of `belief_recompute_queue` rows by the ids `take_next` locked in the same \
         transaction (migration 386): a maintenance-only work queue of claim ids with no \
         `visibility` / `owner_group_id`, on which the application role holds no privilege, so \
         there is nothing a viewer could scope.",
    ),
    (
        "belief_recompute_queue.rs",
        "queued_at_or_before",
        "COUNT of the distinct claim ids in `belief_recompute_queue` (migration 386) queued at \
         or before the drain run's start, for the maintenance drain's run header only: a \
         maintenance-only work queue with no `visibility` / `owner_group_id`, on which the \
         application role holds no privilege; it returns one number.",
    ),
    (
        "bug_report.rs",
        "list_mine_conn",
        "READ through migration 207's principal-bound app-callable definer \
         `epigraph_my_bug_reports` on the requester's STAMPED connection: only the stamped \
         principal's own intake reports (no caller-supplied id or group), filtered in the \
         definer by the intake marker the write definer recorded when the report was filed \
         (migration 272, no application privilege on it) and the claim's author; the viewer is \
         spent on the stamp.",
    ),
    (
        "bug_report.rs",
        "preflight_conn",
        "READ through migration 207's principal-bound app-callable definer \
         `epigraph_bug_report_preflight` on the reporter's STAMPED connection: it takes no \
         argument, reads the principal from the stamped session, writes nothing and answers \
         nothing but the write's own refusal (or a pass) for that principal; the viewer is \
         spent on the stamp.",
    ),
    (
        "bug_report.rs",
        "submit_conn",
        "WRITE through migration 207's principal-bound app-callable definer \
         `epigraph_submit_bug_report` on the reporter's STAMPED connection: the definer takes the \
         author from the stamped session and the owner group from the instance's settings row, \
         never from an argument, and answers only the new row's id and timestamp. Before it, the \
         stamped principal's own id is read to take that author's claim lock. Nothing is \
         read back to the caller; the viewer is spent on the stamp.",
    ),
    (
        "external_identity.rs",
        "lock_claims",
        "Row locks (`FOR NO KEY UPDATE`) on the claims `import_claim_conn` wrote, deduplicated \
         onto or retired, on the importer's stamped transaction, whose row security decides which rows \
         it can lock. No value of a row is returned.",
    ),
    (
        "external_identity.rs",
        "lock_identity",
        "Takes one transaction-scoped advisory lock keyed on an owner group and an external \
         identity. It reads no table.",
    ),
    (
        "external_identity.rs",
        "paper_fields",
        "READ of one `papers` row by the id `import_paper_conn` just resolved in the declared \
         scope, on the importer's stamped connection, whose row security filters `papers` and \
         `external_identifiers`. The values are only compared; none is returned to the caller.",
    ),
    (
        "paper.rs",
        "get_or_create",
        "WRITE of one `papers` row through `get_or_create_stored`, returning only its id: the \
         same declared-scope upsert on the writer's stamped connection, no SQL of its own.",
    ),
    (
        "paper.rs",
        "get_or_create_stored",
        "WRITE (get-or-create) of one `papers` row in the scope its declared `TenancyDecl` \
         names (migration 246), on the writer's stamped connection; a connection rather than \
         an executor because a lost creation race runs the statement a second time. The row \
         security decides: the INSERT is admitted only for an owner group the session \
         writes, and the scope's conflicting row is always one the writer reads (public, or \
         its own group's), whose missing fields it fills only for a writer of the row's \
         owner group (migration 543) and which it otherwise locks and returns as it is. The \
         id and title it returns are that row's; it reads nothing else.",
    ),
    (
        "paper.rs",
        "get_or_create_declaring",
        "The body of `get_or_create_stored` (same statement, same scope, same row security), \
         which also sets a NEW row's `properties`; a hit never touches the stored ones.",
    ),
    (
        "paper.rs",
        "asserted_claims_conn",
        "READ of the ids (and, where the session reads the claim row, the stored \
         content_hash) of the claims one `papers` row asserts through ingest-written \
         `asserts` edges, on the document ingest's own author-stamped transaction, for the \
         paper row that transaction just got or created in its declared scope (backlog \
         8f56a641). Row security on that transaction filters both `edges` and `claims`; every \
         id it can return is one an earlier ingest of that scope's own paper reported to that \
         scope, and it is used only to re-use those ids, never returned to a caller.",
    ),
    (
        "paper.rs",
        "own_group_legacy_claims_conn",
        "READ of the ids and stored content_hash of the claims ONE group owns, non-public, \
         that hold one of the document ingest's global plan ids or stored hashes, on that \
         ingest's own author-stamped transaction, for the group the ingest writes into \
         (backlog 8f56a641: a pre-246 ingest of the same document by that group). The scope is \
         in the SQL (`owner_group_id = $1 AND visibility <> 'public'`), not only row security, \
         so the operator CLI's RLS-bypassing pool reads no other group's row either; used only \
         to re-use the group's own ids, never returned to a caller.",
    ),
    (
        "paper.rs",
        "recorded_under_keys_conn",
        "READ of which of the caller's OWN candidate claim ids (the ones the document it is \
         ingesting would have had before ids carried the document key, backlog 216db143) a \
         `papers` row asserts, with that row's document key, on the document ingest's own \
         author-stamped transaction. In the SQL: only public `papers` rows and, for a \
         non-public ingest, its owner group's, so the operator CLI's RLS-bypassing pool reads \
         no other group's paper either; used only to choose between two ids of the caller's \
         plan, never returned to a caller.",
    ),
    (
        "paper.rs",
        "public_twin_recorded_claims_conn",
        "READ of what the PUBLIC `papers` row of the same document key as the ingest's own \
         in-scope row asserts through in-force ingest-written `asserts` edges, on the document \
         ingest's own author-stamped transaction (backlog 8f56a641: a pre-246 non-public \
         ingest recorded its claims on the one row 246 made public). In the SQL: only when \
         that row asserts one of the ingest group's own non-public rows, and only that group's \
         rows and public rows are returned, never another group's non-public row, so the \
         operator CLI's RLS-bypassing pool reads no other group's row either; used only to \
         re-use those ids, never returned to a caller.",
    ),
    (
        "passkey.rs",
        "create_enrollment",
        "WRITE through migration 124's maintenance-only definer \
         `epigraph_create_passkey_enrollment` into `passkey_enrollments`, an authentication \
         record about a registered human, not a corpus row: no `visibility` / \
         `owner_group_id`, its own triggers enforce every rule (ELV01/ELV03) and write the \
         `platform.passkey_enrollment_created` row. Nothing for a viewer to filter.",
    ),
    (
        "passkey.rs",
        "create_enrollment_on_act",
        "WRITE through migration 130's maintenance-only act-taking \
         `epigraph_create_passkey_enrollment`: as `create_enrollment`, opened `confirmed_act` on \
         a confirmed `passkey.register` act its guard consumes. An authentication record, not a \
         corpus row.",
    ),
    (
        "passkey.rs",
        "get_enrollment",
        "READ of one `passkey_enrollments` row by id for the maintenance CLI. No tenancy \
         columns; 124's FORCEd policy shows an application connection no row at all.",
    ),
    (
        "passkey.rs",
        "revoke",
        "WRITE through 124's maintenance-only `epigraph_revoke_passkey`: the one revoke stamp \
         on one `person_authenticators` row, an authentication record with no tenancy columns.",
    ),
    (
        "passkey.rs",
        "revoke_compromised",
        "WRITE through migration 200's maintenance-only `epigraph_revoke_passkey_compromised`: \
         the revoke stamp on one person's passkey and every passkey enrolled through it, \
         authentication records with no tenancy columns.",
    ),
    (
        "passkey.rs",
        "get",
        "READ of one `person_authenticators` row by id for the maintenance CLI. No tenancy \
         columns; 124's FORCEd policy shows an application connection no row at all.",
    ),
    (
        "passkey.rs",
        "list",
        "READ of `person_authenticators` for the maintenance CLI (`list-passkeys`). No tenancy \
         columns; on an application connection 124's policy returns nothing, which is why the \
         CLI runs it on the maintenance connection.",
    ),
    (
        "passkey_ceremony.rs",
        "live_enrollment",
        "READ of ONE enrollment by id through migration 124's app-callable SECURITY DEFINER \
         `epigraph_enrollment_for_ceremony`, for the anonymous enrollment page (EL-3): it \
         returns only that row's person, reason, label, expiry and challenge, and only while it \
         is live, and enumerates nothing. An authentication record about a principal, not a \
         corpus row: no `visibility` / `owner_group_id`, and the page has no principal a \
         Viewer could carry.",
    ),
    (
        "passkey_ceremony.rs",
        "anchor",
        "READ of ONE enrollment's anchor by id through migration 200's app-callable SECURITY \
         DEFINER `epigraph_enrollment_anchor`, for the anonymous enrollment page's anchored \
         path: the act a live enrollment was opened on and the passkey that confirmed it, and \
         only while the enrollment is live; it enumerates nothing. Authentication records \
         about one principal, not corpus rows, and the page has no principal a Viewer could \
         carry.",
    ),
    (
        "passkey_ceremony.rs",
        "store_challenge",
        "WRITE through 124's app-callable definer `epigraph_set_passkey_enrollment_challenge` \
         (the ceremony state of one live enrollment, by id). The table's guard refuses a \
         non-live enrollment (ELV04); nothing for a viewer to filter.",
    ),
    (
        "passkey_ceremony.rs",
        "complete",
        "WRITE through 124's app-callable definer `epigraph_complete_passkey_enrollment`: the \
         passkey a verified ceremony registered, consuming its enrollment. Every rule is the \
         tables' (ELV01/ELV03/ELV04, user verification a CHECK) and the audit row their \
         trigger's; nothing for a viewer to filter.",
    ),
    (
        "passkey_ceremony.rs",
        "pending",
        "READ of ONE enrollment's pending credential by id through migration 387's \
         app-callable SECURITY DEFINER `epigraph_enrollment_pending`, for the anonymous \
         enrollment page's anchor confirmation: the credential held pending on a live \
         enrollment, its anchor ceremony state and the anchor's signature counter, only while \
         the enrollment is live; it enumerates nothing. Authentication records about one \
         principal, not corpus rows, and the page has no principal a Viewer could carry.",
    ),
    (
        "passkey_ceremony.rs",
        "store_pending",
        "WRITE through 387's app-callable definer `epigraph_set_passkey_enrollment_pending` \
         (the credential an anchored ceremony registered, held pending on one live act \
         enrollment, by id). The table's guard decides (ELV03 once only, ELV04 not live); \
         nothing for a viewer to filter.",
    ),
    (
        "passkey_ceremony.rs",
        "store_anchor_challenge",
        "WRITE through 387's app-callable definer `epigraph_set_enrollment_anchor_challenge` \
         (the anchor ceremony's state on one live enrollment holding a pending credential, by \
         id). The table's guard refuses one with nothing pending (ELV04); nothing for a viewer \
         to filter.",
    ),
    (
        "passkey_ceremony.rs",
        "admit",
        "WRITE through 387's app-callable definer `epigraph_admit_pending_passkey_enrollment`: \
         the pending credential of one live enrollment, by id, recorded from its stored \
         columns after the API verified the anchor's assertion, consuming the enrollment. \
         Every rule is the definer's and the tables' (ELV04 / 124's guards; a counter that \
         did not advance is returned as NULL and audited) and the audit rows its own; \
         nothing for a viewer to filter.",
    ),
    (
        "ego.rs",
        "untenanted_entity_types",
        "Reads `entity_types` -- the schema REGISTRY (type_name, schema_name, table_name, \
         id_column, tenancy_tier, ...), not a tenant table. Measured at migration head: it \
         carries neither `visibility` nor `owner_group_id`, `relrowsecurity` and \
         `relforcerowsecurity` are both false, and it is absent from migration 062's `tier_a` \
         array, so there is no column to attach a predicate to and no policy for a session GUC \
         to select. Same relation and same posture as `entity_type.rs::get_by_name_conn` / \
         `resolve_row` above. WHAT IT IS FOR: `/claims/:id/ego` may emit a bare typed node only \
         for a neighbour type that has no tenancy of its own, and this fn reads that set from \
         the registry rather than hard-coding it -- so a type registered after the route was \
         written is WITHHELD rather than published. Giving it a Viewer would filter the \
         registry, which is exactly backwards: the set of untenanted types is not viewer-\
         dependent, and narrowing it per viewer would publish MORE types to a member, not fewer.",
    ),
    (
        "elevated_access.rs",
        "record",
        "WRITE through migration 127's app-callable definer `epigraph_record_elevated_access` \
         (EL-8), on a connection `ScopedPool::record_elevated_access` has STAMPED with the \
         ELEVATED viewer (it refuses any other): the definer refuses an unelevated connection \
         (ELV07), takes the person and session from the stamped elevation, and decides the \
         owner groups itself. The row is the log of a read, not a corpus row; there is nothing \
         for a viewer to filter, and the viewer is spent on the stamp.",
    ),
    (
        "elevation_ceremony.rs",
        "create_ticket",
        "WRITE through migration 125's PRINCIPAL-BOUND app-callable definer \
         `epigraph_create_elevation_ticket` (EL-5): the caller passes its connection STAMPED with \
         the requester's viewer, and the definer takes the person from `epigraph_principal_id()`, \
         never from an argument. An authentication record about a principal, not a corpus row: \
         no `visibility` / `owner_group_id`; the table's guard enforces who may elevate (ELV02).",
    ),
    (
        "elevation_ceremony.rs",
        "live_ticket",
        "READ of ONE ticket by id through migration 125's app-callable SECURITY DEFINER \
         `epigraph_ticket_for_ceremony`, for the anonymous elevation page (EL-5): only that \
         ticket's person, client, family, mode, reason, expiry and challenge, only while it is \
         live, no secret, and it enumerates nothing. An authentication record about a principal, \
         not a corpus row, and the page has no principal a Viewer could carry.",
    ),
    (
        "elevation_ceremony.rs",
        "passkeys",
        "READ through 125's app-callable definer `epigraph_passkeys_for_ticket`: the TICKET \
         person's live passkeys (the ceremony's allowCredentials and verifying keys), only while \
         the ticket is live, never anyone else's. Authentication records, not corpus rows.",
    ),
    (
        "elevation_ceremony.rs",
        "store_challenge",
        "WRITE through 125's app-callable definer `epigraph_set_elevation_ticket_challenge` (the \
         ceremony state of one live ticket, by id); the table's guard refuses a non-live ticket \
         (ELV06). Nothing for a viewer to filter.",
    ),
    (
        "elevation_ceremony.rs",
        "confirm",
        "WRITE through 125's app-callable definer `epigraph_confirm_elevation`: an assertion over \
         one live ticket, which opens a session or RETURNS an audited refusal. Every rule (the \
         credential is the ticket person's, the counter, the backup flag, D2 re-checked at use) \
         is the definer's and the tables'; nothing for a viewer to filter.",
    ),
    (
        "elevation_ceremony.rs",
        "record_standing_refusal",
        "WRITE through 285's app-callable definer `epigraph_record_passkey_standing_refusal`: \
         one `platform.passkey_standing_refused` audit row for a live ticket or act, by id, \
         naming a live passkey of ITS person (the definer derives the person and refuses any \
         other passkey). An audit row about a principal, not a corpus row; the ceremony page \
         has no principal a Viewer could carry.",
    ),
    (
        "elevation_ceremony.rs",
        "redeem",
        "WRITE through 125's app-callable definer `epigraph_redeem_elevation_ticket`, for the \
         token endpoint's elevate grant (pre-authentication: the redeem secret's SHA-256 is the \
         credential): it answers pending / issued ONCE / invalid for one grant-mode ticket and \
         marks it redeemed. An authentication record, not a corpus row.",
    ),
    (
        "elevation_ceremony.rs",
        "end",
        "WRITE through 125's principal-bound app-callable definer `epigraph_end_elevation`, on \
         the requester's STAMPED connection: it ends only the stamped principal's own live \
         session (a privileged session, any). Nothing for a viewer to filter.",
    ),
    (
        "elevation_ceremony.rs",
        "live",
        "READ through 125's principal-bound app-callable definer `epigraph_elevation_live`, on a \
         connection STAMPED with the requester's scoped viewer (EL-6, `Viewer::resolve_elevated`): \
         the stamped principal's own live elevation session on one family, or nothing. It is the \
         input that BUILDS a viewer, an authentication record about a principal rather than a \
         corpus row, so there is no viewer yet to filter it by.",
    ),
    (
        "role_assignment.rs",
        "grant",
        "WRITE through migration 123's maintenance-only definer `epigraph_grant_role` into \
         `role_assignments`, an AUTHORITY record about a principal, not a corpus row: it has no \
         `visibility` / `owner_group_id`, its own triggers enforce every rule (CUS01-03) and its \
         audit trigger writes the `platform.role_granted` row. Nothing for a viewer to filter.",
    ),
    (
        "role_assignment.rs",
        "grant_on_act",
        "WRITE through migration 130's maintenance-only act-taking `epigraph_grant_role`: as \
         `grant`, on a confirmed `role.grant` act the table's guard consumes. An authority \
         record, not a corpus row.",
    ),
    (
        "role_assignment.rs",
        "end_on_act",
        "WRITE through migration 130's maintenance-only act-taking \
         `epigraph_end_role_assignment`: as `end`, on a confirmed `role.end` act the table's \
         guard consumes. An authority record, not a corpus row.",
    ),
    (
        "role_assignment.rs",
        "end",
        "WRITE through 123's maintenance-only `epigraph_end_role_assignment`: the one revoke \
         stamp on one `role_assignments` row, an authority record with no tenancy columns.",
    ),
    (
        "role_assignment.rs",
        "get",
        "READ of one `role_assignments` row by id. No tenancy columns; 123's FORCEd \
         self-or-definer policy already narrows an application connection to the caller's own \
         assignments, and the operator CLI reads it on the maintenance connection.",
    ),
    (
        "role_assignment.rs",
        "list",
        "READ of `role_assignments` for the maintenance CLI (`list-role-assignments`). No \
         tenancy columns; on an application connection 123's self-or-definer policy narrows it \
         to the caller's own rows, which is why the CLI runs it on the maintenance connection.",
    ),
    (
        "role_assignment.rs",
        "live_for",
        "READ through 123's subject-bound `epigraph_role_assignment_for` (answers about the \
         session principal, or anyone on a privileged session): one assignment id, an authority \
         fact about the caller, not a corpus row.",
    ),
    (
        "role_assignment.rs",
        "holds_elevating_role",
        "READ of the `platform_roles` catalog (readable by every session) through 123's \
         subject-bound `epigraph_holds_role`: whether the session principal holds a live \
         assignment of an elevating role (the MCP manifest's `sudo` listing, D2). One boolean, \
         an authority fact about the caller, not a corpus row.",
    ),
    (
        "role_assignment.rs",
        "record_custodial_act",
        "WRITE through 123's maintenance-only `epigraph_record_custodial_act`: one \
         `platform.custodial_act` security_events row, refused (CUS04) unless the named \
         assignment is live and held by the actor. An audit record, not a corpus row.",
    ),
    (
        "role_assignment.rs",
        "record_custodial_act_on_act",
        "WRITE through migration 130's maintenance-only act-taking \
         `epigraph_record_custodial_act`: as `record_custodial_act`, consuming a confirmed \
         `claim.custodial_supersede` act whose args the recorder recomputes from the stored \
         successor. An audit record, not a corpus row.",
    ),
    (
        "maintenance_lock.rs",
        "try_take",
        "NO TABLE. `SELECT pg_try_advisory_lock($1)` on the maintenance timer's own connection \
         (operator decision D9, batch W12a): it reads and writes no row of any table, so there \
         is nothing a viewer could filter. The connection is the timer's, held for its run.",
    ),
    (
        "maintenance_lock.rs",
        "release",
        "NO TABLE. `SELECT pg_advisory_unlock($1)`, the inverse of `try_take`; it touches no \
         row of any table.",
    ),
    (
        "foreign_attach.rs",
        "is_foreign_public_claim",
        "ROUTING QUESTION, not a disclosure (migration 114). Returns one boolean: whether the \
         STAMPED session would attach to this claim as a non-owner. Its read of `claims` is the \
         session's own RLS-filtered read (the answer for a claim the session cannot see is \
         `false`, the same as for a missing one), it projects no column, and every caller \
         (`update_with_evidence`, `submit_ds_evidence`, `report_workflow_outcome`) asks it on the \
         same stamped transaction on which the claim is read through the caller's viewer.",
    ),
    (
        "foreign_attach.rs",
        "is_operator_team_public_claim",
        "ROUTING QUESTION, as `is_foreign_public_claim` above (migrations 392 and 469): one \
         boolean, whether this PUBLIC claim is owned by a team the stamped session's live human \
         operator writes, on the session's own RLS-filtered read. Its caller, the novelty gate's \
         `corroborate`, read the claim through the caller's viewer on the same transaction.",
    ),
    (
        "foreign_attach.rs",
        "may_add_own_evidence",
        "WRITE path, an authority check: one boolean, whether the stamped session may add \
         evidence to this claim as its owner's side does, for evidence that writes no `evidence` \
         row whose policy would answer it. Read under the session's own row security, so a claim \
         it cannot see answers false. Its caller, `update_with_evidence`, read the claim through \
         the caller's viewer on the same transaction.",
    ),
    (
        "claim.rs",
        "supersede_conn",
        "WRITE. The body of `supersede`, moved onto a caller-owned connection so the HTTP route \
         can run it on a viewer-stamped transaction (batch H-a); the SQL is unchanged. Its one \
         read (`SELECT agent_id, is_current, labels ... FOR the old claim`) is part of the \
         mutation it guards, not a disclosure, and carries the same VISIBILITY-EXEMPT note it \
         always had. Authorisation is claims_tenancy's / edges_tenancy's WITH CHECK against the \
         connection's stamp; the route reads the target through the caller's viewer first.",
    ),
    (
        "vector_scan.rs",
        "begin_iterative_hnsw",
        "NO ROW READ. A crate-private helper that opens a savepoint and sets two \
         transaction-local pgvector knobs (`hnsw.iterative_scan`, `hnsw.ef_search`) for the \
         viewer-spliced kNN read its caller runs next (backlog a507966d); it reads and writes no \
         table, so there is nothing to filter.",
    ),
    (
        "vector_scan.rs",
        "begin_iterative_ivfflat",
        "NO ROW READ. A crate-private helper that opens a savepoint and sets one \
         transaction-local pgvector knob (`ivfflat.iterative_scan`) for the viewer-spliced kNN \
         read its caller runs next (backlog b00aa40e); it reads and writes no table, so there is \
         nothing to filter.",
    ),
    (
        "vector_scan.rs",
        "begin_bounded_scan",
        "NO ROW READ. A crate-private helper that opens a savepoint and sets a capped \
         `statement_timeout` for the viewer-spliced distance scan its caller runs next (backlog \
         e54da21d). Its one read is `pg_settings`, for the caller's own timeout; it reads and \
         writes no table, so there is nothing to filter.",
    ),
    (
        "vector_scan.rs",
        "begin_exact_vector_scan",
        "NO ROW READ. A crate-private helper that opens a savepoint and sets transaction-local \
         planner knobs (`enable_indexscan` off; seqscan, bitmapscan, sort on) and a capped \
         `statement_timeout` for the exact retry of the viewer-spliced kNN read its caller runs \
         next (backlog 28b79b1e). Its one read is `pg_settings`, for the caller's own timeout; \
         it reads and writes no table, so there is nothing to filter.",
    ),
    (
        "claim.rs",
        "update_labels_conn",
        "WRITE. Label mutation on a claim the caller has already fetched under a viewer predicate \
         on the same connection; under migration 077 the claims_tenancy WITH CHECK (keyed on \
         epigraph_writable_groups()) is what authorises the row, not a read predicate. The \
         write-side gate is 16b's, not this lint's.",
    ),
    (
        "claim.rs",
        "patch_claim_atomic_conn",
        "WRITE. Arrived by a SIGNATURE change, not a new function: its parameter was a \
         `sqlx::Transaction`, which this rule does not read, and it now takes the \
         `&mut PgConnection` a stamped `ScopedTx` derefs to, so the MCP `patch_claim` tool can \
         reach it on an author-stamped transaction. Same argument as update_labels_conn: the \
         FOR UPDATE read is part of the mutation it guards, and claims_tenancy's WITH CHECK \
         (keyed on epigraph_writable_groups()) authorises the row. Both callers check the \
         caller's read authority with a viewer-filtered get before they reach it.",
    ),
    (
        "claim.rs",
        "declare_dedup_identity",
        "NO ROW READ. A module-private helper that sets or clears the transaction-local \
         `DEDUP_IDENTITY_SETTING` (`set_config(.., true)`) that migration 369's guard reads \
         (backlog 69c78f9a): only the dedup act's identity-edge writer (around its one INSERT, \
         in a savepoint of its own) and the legacy identity-edge backfill call it, each \
         clearing it again after its writes. It reads and writes no table, so there is no \
         row for a viewer to filter.",
    ),
    (
        "claim.rs",
        "lock_content_hash_agent",
        "NO ROW READ. Takes a transaction-scoped advisory lock keyed on (content_hash, agent_id) \
         (backlog 00f1a517, migration 150) and returns nothing: it reads no table, so there is \
         no row for a viewer to filter. Its callers follow it with their own find: \
         create_or_get_signed and POST /claims' if_not_exists=false branch with \
         find_by_content_hash_and_agent, which takes the caller's viewer; create_conn_serialized \
         and consolidate_act_conn with their existing VISIBILITY-EXEMPT write-path probes; or, \
         for the writers that have no find, with their INSERT.",
    ),
    (
        "claim.rs",
        "lock_claim_create",
        "NO ROW READ. lock_content_hash_agent for a create that dedups on (content_hash, \
         agent_id) and may write a public row: the pair, and the text alone (the lock the \
         creates that dedup on the text take), in lock-key order. It reads no table.",
    ),
    (
        "claim.rs",
        "lock_claim_author",
        "NO ROW READ. The agent level of lock_content_hash_agent alone, a transaction-scoped \
         advisory lock, for a writer that locks rows before it knows its text. It reads no table.",
    ),
    (
        "claim.rs",
        "lock_claim_any_visibility",
        "NO ROW READ. lock_claim_create for a row whose visibility is not known yet: both \
         advisory locks. It reads no table.",
    ),
    (
        "claim.rs",
        "lock_content_hash_agents",
        "NO ROW READ. lock_content_hash_agent for many pairs at once, in lock-key order \
         (backlog 5b587ae8): it reads no table and returns only how many locks it took. Its \
         caller follows it with the per-pair creates, whose finds take the caller's viewer \
         (create_or_get) or are the existing VISIBILITY-EXEMPT write-path probes.",
    ),
    (
        "claim.rs",
        "lock_new_claims",
        "WRITE path, discloses nothing. As lock_content_hash_agents, skipping a claim whose id, \
         or (for one with no id) whose content_hash, has a row this session can see (and, for \
         a content_hash, a create of the same declaration may resolve to: a public one, for a \
         public create): those probes are create_with_id_if_absent's ON CONFLICT (id) decision \
         and create_conn's own unlocked VISIBILITY-EXEMPT dedup find, run on the writer's \
         transaction. They decide only which locks to take; the function returns a lock count, \
         never a row.",
    ),
    (
        "claim.rs",
        "lock_pairs_in_key_order",
        "WRITE path, discloses nothing. The body of lock_content_hash_agents and \
         lock_new_claims: the agent and pair advisory locks in key order, a transaction-local \
         note of the agents locked whole, and (for the latter) the id or content-hash probe of \
         the create that follows, on the caller's transaction, which decides only which locks to \
         take. Returns a lock count, never a row.",
    ),
    (
        "claim.rs",
        "agents_past_the_pair_limit",
        "NO ROW READ. Decides which agents lock_pairs_in_key_order locks as a whole, from the \
         lock-table settings and this session's own entries in pg_locks, and takes the bulk slots \
         of the locks that are left. It reads no table of this schema.",
    ),
    (
        "claim.rs",
        "draw_bulk_slots_for_links",
        "NO ROW READ. From the lock-table settings and this session's own entries in pg_locks, \
         takes the bulk slots of a document ingest's link locks, or refuses. It reads no table \
         of this schema.",
    ),
    (
        "claim.rs",
        "try_bulk_slots",
        "NO ROW READ. Tries advisory locks (the bulk slots) for agents_past_the_pair_limit and \
         draw_bulk_slots_for_links, all or none. It reads no table of this schema.",
    ),
    (
        "claim.rs",
        "wait_for_bulk_slots",
        "NO ROW READ. Waits for advisory locks (the bulk slots) for agents_past_the_pair_limit, \
         picking them by who holds them in pg_locks. It reads no table of this schema.",
    ),
    (
        "claim.rs",
        "refuse_agent_lock_upgrade",
        "NO ROW READ. Looks in pg_locks for a shared agent lock this session already holds, \
         before lock_pairs_in_key_order asks for it exclusively. It reads no table of this schema.",
    ),
    (
        "claim.rs",
        "share_agents_or_give_up",
        "NO ROW READ. Takes the agents' shared advisory locks under a short lock_timeout, for \
         lock_content_hash_agent and lock_pairs_in_key_order. It reads no table of this schema.",
    ),
    (
        "claim.rs",
        "set_lock_timeout",
        "NO ROW READ. Sets the transaction-local lock_timeout for share_agents_or_give_up.",
    ),
    (
        "claim.rs",
        "set_statement_timeout",
        "NO ROW READ. Sets the transaction-local statement_timeout back after \
         lock_keys_or_give_up and wait_for_bulk_slots.",
    ),
    (
        "claim.rs",
        "lock_keys_or_give_up",
        "NO ROW READ. Takes the pair and text advisory locks by their keys under a short \
         statement_timeout, for lock_content_hash_agent and lock_pairs_in_key_order. It reads no \
         table of this schema.",
    ),
    (
        "claim.rs",
        "lock_keys",
        "NO ROW READ. Waits for the pair and text advisory locks by their keys, for \
         lock_keys_or_give_up and lock_pairs_in_key_order. It reads no table of this schema.",
    ),
    (
        "claim.rs",
        "update_trace_id_conn",
        "WRITE, by delegation only: a one-line wrapper over the generic-executor \
         update_trace_id (EXECUTOR_WITHOUT_VIEWER), kept so callers can pass `&mut tx` by \
         deref coercion. Same argument as update_labels_conn: an UPDATE on an already-fetched \
         claim, authorised by claims_tenancy's WITH CHECK rather than by a spliced read predicate.",
    ),
    (
        "claim.rs",
        "update_truth_value_conn",
        "WRITE, by delegation only: a one-line wrapper over the generic-executor \
         update_truth_value (EXECUTOR_WITHOUT_VIEWER), kept so callers can pass `&mut tx` by \
         deref coercion. Same argument as update_labels_conn: an UPDATE on an already-fetched \
         claim, authorised by claims_tenancy's WITH CHECK rather than by a spliced read predicate.",
    ),
    (
        "claim_encryption.rs",
        "get_by_claim_id_conn",
        "READ, and the only exempt read that touches a tenanted table — so it is the one to \
         re-check. Its two callers both run it on the SAME viewer-stamped connection after a \
         viewer-spliced read has already resolved the parent claim: routes/claims.rs::get_claim \
         immediately after ClaimRepository::get_by_id_with_labels(&mut *read, &viewer, id), and \
         its batch sibling list_claims per item of ClaimRepository::list_conn(&mut read, \
         &viewer, ..), so the authority decision has been made earlier on the same connection. \
         claim_encryption is additionally in migration 077's `enc` protected array, so RLS \
         backstops it from step 11d onward. A shard that ever calls this WITHOUT the preceding \
         gated fetch must give it a Viewer instead of inheriting this entry.",
    ),
    (
        "claim_encryption.rs",
        "insert_conn",
        "WRITE. Writes the encryption row for a claim created in the same transaction; the row's \
         tenancy is the parent claim's, established by the INSERT that precedes it.",
    ),
    (
        "entity_type.rs",
        "get_by_name_conn",
        "READ of the `entity_types` registry by name, plus its `to_regclass` probe. The \
         registry is instance-wide and carries no tenancy, so a viewer would filter nothing. \
         Connection-taking since batch W12b (migration 120) so the HTTP edge create route's \
         read-through rides its caller-stamped write transaction, under a SAVEPOINT.",
    ),
    (
        "event.rs",
        "log_bounds",
        "READ of positions in the event log (migration 499), through 538's definer \
         `epigraph_event_log_bounds`: the snapshot horizon, the highest \
         `events.written_xact` below it, and the transaction and `graph_version` where the page's \
         scan budget ends. The horizon moves with every write \
         transaction in the cluster. By replaying cursors, a caller can learn how many hidden \
         events there are, their `graph_version` numbers, and which share a transaction with \
         each other or with an event the caller can read. No event id, type, actor, payload or \
         claim is returned. The events themselves are read by `EventRepository::fetch`, which \
         splices the viewer.",
    ),
    (
        "event.rs",
        "publish_or_log_conn",
        "WRITE, append-only. Publishes an event row inside the caller's transaction and returns \
         only the new id. The read side of `events` is where tenancy is enforced \
         (EventRepository::list, and hidden_claim_ids for the Rust-callable half); an append has \
         no rows to filter.",
    ),
    (
        "evidence.rs",
        "link_to_claims_signed_conn",
        "WRITE (backlog 2d60f619): the evidence row's `evidence -> claim` edge, inside the \
         caller's evidence-write transaction (or the maintenance backfill's batch). It delegates \
         to EdgeRepository::create_if_absent_including_retracted_signed_conn, itself exempt here, \
         and returns only the edge id it wrote or found. The edge's tenancy is the edges \
         trigger's meet of its endpoints, so there is nothing for a viewer to filter.",
    ),
    (
        "evidence.rs",
        "same_tenancy_duplicate",
        "READ inside an evidence write's own transaction (migration 171, backlog 12b68201): the \
         owner and visibility of the row the caller just wrote, an advisory lock, then whether \
         another row with the same digest, claim, owner AND visibility exists, or, for a public \
         row, a public one the same person filed under another owner. Private, and the match \
         is restricted to the tenancy of the row the caller was allowed to write and to public \
         rows, so it can only find a row the caller could read; a viewer predicate would add \
         nothing and must not widen the match. Returns one boolean.",
    ),
    (
        "group_key_epoch.rs",
        "create_epoch_conn",
        "WRITE. Creates a key epoch for a group inside the membership/rotation transaction that \
         has already authorised the group. group_key_epochs carries its own policy in migration \
         077 (section 8), which is what gates the row once step 11d lands.",
    ),
    (
        "group_membership.rs",
        "get_member_role_conn",
        "READ of `group_memberships`, which carries neither `visibility` nor `owner_group_id` — it \
         is not in migration 062's tier_a array and schema_contract.rs pins its eight columns — so \
         there is no predicate a Viewer could be spent on. It answers the authorization question \
         itself (is this principal an admin of THIS group) for POST /groups/:id/rotate and the \
         two member routes, on the same ScopedPool::begin_as transaction that performs the \
         write, so the decision and the write cannot be taken on different connections. Its tenancy backstop is migration \
         077 section 7's group_memberships_tenancy policy, which selects on the CONNECTION.",
    ),
    (
        "group_key_epoch.rs",
        "rotate_conn",
        "READs with nothing to filter on. `group_memberships` is locked FOR UPDATE and its live \
         roster read through migration 273's function; that table carries neither `visibility` nor \
         `owner_group_id` — it is not in migration 062's tier_a array — so there is no predicate \
         a Viewer could be spent on; narrowing it to a viewer's own memberships would break the \
         very contract the function enforces, which is that the submission covers EVERY live \
         member. The `groups` read is `properties->>'kms_key_ref'` on the one group the caller \
         has already been authorised as an admin of, on this same stamped transaction. Its \
         tenancy backstop is migration 077 section 7's group_memberships_tenancy policy and the \
         groups_tenancy policy, both of which select on the CONNECTION.",
    ),
    (
        "oauth_client.rs",
        "get_by_id_conn",
        "READ, but of a table with NO tenancy at all. `oauth_clients` has neither `visibility` nor \
         `owner_group_id`, is in none of migration 077's protected arrays, and 077 states in its \
         own comment that it deliberately gets NO policy and is NOT in 079's array — because a \
         policy there would make the token mint's `UPDATE oauth_clients SET agent_id` match zero \
         rows. There is nothing for a Viewer to filter on; adding one would be decoration.",
    ),
    (
        "privatization.rs",
        "load_plan_conn",
        "READ of `privatization_plans`, which has NO tenancy column at all — no `visibility`, no \
         `owner_group_id` — so there is no predicate to splice and a `Viewer` parameter could not \
         be spent. Its tenancy is migration 087's `privatization_plans_read` policy (instance \
         admin AND group admin of the plan's target group), which selects on the CONNECTION, so \
         this must be given a STAMPED app connection; on a maintenance connection \
         `epigraph_bypass()` is true and the policy admits every row. The projected columns carry \
         no entity ids.",
    ),
    (
        "privatization.rs",
        "list_plans_conn",
        "READ of `privatization_plans`, same absent-tenancy-column argument as `load_plan_conn`. \
         It is the one of the three that does NOT rely on 087's policy alone: FINAL-PLAN §6.6's \
         conjunction is spliced into its `WHERE` from the same session helpers the policy uses, so \
         two independent filters bind. That predicate is written by hand rather than by \
         `Viewer::splice`, because a `Viewer` filters on row columns this table does not have.",
    ),
    (
        "privatization.rs",
        "load_plan_items_conn",
        "READ of `privatization_plan_items`, which likewise has no `visibility` and no \
         `owner_group_id`; migration 087's `privatization_plan_items_read` resolves the target \
         group THROUGH the plan row. Its projection DOES carry entity ids, and 087's policy is not \
         the same property as being able to read each selected claim — so its caller must re-render \
         them through `visible_previews`, which takes the actor's viewer. A future widening of this \
         statement into a join on `claims` would be a viewer-less read of tenanted content and must \
         take a `&Viewer` instead of inheriting this entry.",
    ),
    // ---- PR-18 (18c): the apply/revert state machine. --------------------
    //
    // Nineteen entries at once, and the shape of the argument is the same for
    // all of them, so it is stated here rather than nineteen times: NONE of
    // `privatization_plans`, `privatization_plan_items` or `privatization_audit`
    // has a `visibility` column or an `owner_group_id`, so there is no predicate
    // for a `Viewer` to splice and a `Viewer` parameter could not be spent. Their
    // tenancy is migrations 083/087/088's policies, which select on the
    // CONNECTION. Each entry below says which connection it must be given and
    // what goes wrong on the other one, because that — not a viewer — is the
    // control.
    (
        "privatization.rs",
        "load_plan_for_update_conn",
        "READ of `privatization_plans` with `FOR UPDATE`, for the job handler's re-validation. \
         MUST be the maintenance connection: on a stamped app connection 087's SELECT policy \
         hides a plan the session does not administer, and a job handler has no session principal \
         at all, so it would read `None` for every plan and abort legitimate work. The row lock is \
         the point — the six conditions must be checked against a row nothing can move before the \
         state flip.",
    ),
    (
        "privatization.rs",
        "transition_plan_conn",
        "WRITE. The plan state machine (approve / dispatch / cursor / finish), authorised by \
         migration 088's bypass-only UPDATE policy and by 080's `pp_four_eyes` CHECK and 081's \
         approver guard, which bind the maintenance connection too. There is nothing to filter: \
         every arm names one plan by primary key and returns a row COUNT, never a row.",
    ),
    (
        "privatization.rs",
        "frozen_digest_conn",
        "READ of `privatization_plan_items`, projecting `(kind, entity_id)` into a BLAKE3 digest \
         and returning 32 bytes. The entity ids never leave the function, which is why this is not \
         the disclosure `load_plan_items_conn` is fenced against. Maintenance connection: the \
         digest must describe the WHOLE frozen set, and a policy-filtered subset would hash to \
         something else and refuse every apply.",
    ),
    (
        "privatization.rs",
        "is_live_group_admin_conn",
        "READ of `group_memberships` through migration 273's `epigraph_group_live_roster` (live \
         admins only, backlog a91d957d), which carries no `visibility` column. MUST be the \
         maintenance connection: the roster answers a session that may read the group's roster, \
         and this asks about the APPROVER rather than about the session, so on an app connection \
         an authorised approver reads as revoked. Returns a boolean and no rows.",
    ),
    (
        "privatization.rs",
        "begin_batch_conn",
        "Neither read nor write: `SET LOCAL lock_timeout`, `SET LOCAL statement_timeout` and the \
         one global `pg_advisory_xact_lock` every privatization batch serialises on (ops F12). It \
         touches no table, so there is no tenancy to filter; it takes a connection because a \
         `SET LOCAL` and an advisory lock are properties of a transaction rather than of a pool.",
    ),
    (
        "privatization.rs",
        "next_batch_conn",
        "READ of `privatization_plan_items` with `FOR UPDATE`, one batch of work. Its projection \
         DOES carry entity ids, and the reason that is not a disclosure is that its ONLY caller is \
         a job handler with no requesting principal, whose use of those ids is to write them into \
         `claims` and `privatization_audit`. Maintenance connection: a filtered batch would leave \
         items pending while the plan advanced to `applied`.",
    ),
    (
        "privatization.rs",
        "mark_items_conn",
        "WRITE of `privatization_plan_items.state`, authorised by migration 088's bypass-only \
         UPDATE policy. Takes the ids the batch has just processed and returns a row count; there \
         is no read whose result reaches a caller.",
    ),
    (
        "privatization.rs",
        "lock_claims_in_id_order_conn",
        "LOCKING READ of `claims` (545's `epigraph_lock_claims_for_audience_change`), returning \
         nothing: the id-order pre-lock `seal_claims_conn`, `unseal_claims_conn`, \
         `restrict_claims_conn` and `restore_claims_conn` take before their own writes (backlog \
         d1818fd0). It takes no `Viewer` for those writes' reason: it must lock exactly the rows \
         they write, on the same maintenance connection, and a viewer predicate would narrow the \
         lock to rows somebody can see while the write still reaches the rest.",
    ),
    (
        "privatization.rs",
        "lock_workflows_for_writes_conn",
        "`LOCK TABLE workflows` in the mode a plan job's own writes take: it reads no row and returns \
         nothing.",
    ),
    (
        "privatization.rs",
        "lock_public_plans_of_claims_conn",
        "READ of `workflows` and `edges` ids, then the rows' lock through 545's \
         `epigraph_lock_workflows_for_audience_change`, \
         returning nothing: `restrict_plan_items_conn` takes the public plans that execute the \
         batch's claims before the claims, the order every plan edit takes them in. No `Viewer`, \
         for `lock_claims_in_id_order_conn`'s reason: it must reach every row \
         `restrict_plan_workflows_conn` may move on the same maintenance connection.",
    ),
    (
        "privatization.rs",
        "restrict_claims_conn",
        "WRITE of `claims.visibility` and `claims.owner_group_id` — the whole of `restrict` mode. \
         This is a tenanted table, and it takes no `Viewer` because a viewer predicate on a \
         privatization UPDATE would narrow it to what somebody can already see, which is the \
         opposite of the operation. The authorisation is FINAL-PLAN §6.5.5's re-validation in the \
         job handler; the D4 admin surface is what §0.1 grants this write to.",
    ),
    (
        "privatization.rs",
        "restrict_plan_items_conn",
        "READ of `privatization_plan_items` joined to `claims`, then `restrict_claims_conn` over \
         the rows that still carry their frozen pre-image. No `Viewer`, for \
         `restrict_claims_conn`'s reason: a viewer predicate would report a row it hid as one that \
         changed since the preview and leave it public. Runs in the apply batch's maintenance \
         transaction; the ids it returns go to item states and audit rows, never to a response.",
    ),
    (
        "privatization.rs",
        "plan_conflicts_conn",
        "READ of `privatization_plan_items` joined to `claims`: the plan's items another group \
         privately owns. Unfiltered because a conflict the actor cannot read must still refuse or \
         be counted; a filtered answer would let an `abort` plan proceed over exactly those rows. \
         Its ids reach a response only through `visible_conflicts`, under the actor's `Viewer`.",
    ),
    (
        "privatization.rs",
        "apply_meets_plaintext_count_conn",
        "READ of `privatization_plan_items`, `claims`, `evidence` and the two encryption tables, \
         returning a COUNT and no ids: the sealed claims an apply would move while they carry \
         evidence that is not sealed. Maintenance connection, because the database refuses that \
         move whoever asks and a filtered count would let the plan start.",
    ),
    (
        "privatization.rs",
        "revert_meets_plaintext_count_conn",
        "`apply_meets_plaintext_count_conn` for the claims a revert would give back: the same \
         tables, a COUNT and no ids, and the same reason.",
    ),
    (
        "privatization.rs",
        "public_items_of_other_groups_conn",
        "READ of `privatization_plan_items` joined to `claims`: the plan's PUBLIC items another \
         group owns, for the preview. Same connection as `plan_conflicts_conn`, in the plan's own \
         transaction, and it returns public rows only. The response names them through \
         `visible_conflicts`, under the actor's `Viewer`.",
    ),
    (
        "privatization.rs",
        "conflicts_not_administered_conn",
        "READ of the group roster through `is_live_group_admin_conn`, and the same argument: it \
         asks about the DISPATCHER on the maintenance connection. Returns a subset of its input.",
    ),
    (
        "privatization.rs",
        "judge_conflicts_conn",
        "Composes `plan_conflicts_conn` and `conflicts_not_administered_conn` into the plan's \
         apply verdict, for the apply route and the job handler's re-validation. Same connection \
         and the same reason: a filtered verdict would clear a plan because its conflicts are \
         hidden.",
    ),
    (
        "privatization.rs",
        "restrict_plan_workflows_conn",
        "WRITE of `workflows.visibility` and `workflows.owner_group_id`: the plan half of \
         `restrict` (ruling R-98 Q8(a)), moving a PUBLIC row into the target group only when \
         every level 0..2 claim it executes is now there. It reads `edges` and `claims` to decide \
         that and takes no `Viewer` for `restrict_claims_conn`'s reason: a viewer-narrowed read \
         of the plan's claims would decide on the rows somebody can see. Runs in the apply \
         batch's maintenance transaction behind the handler's re-validation; returns the moved \
         ids and their pre-images, which the batch records in the audit trail.",
    ),
    (
        "privatization.rs",
        "record_workflow_moves_conn",
        "WRITE (INSERT) of `privatization_audit` rows recording the `workflows` rows an apply \
         batch moved, with their pre-images. Same table and argument as \
         `record_item_audit_conn`: the audit trail is append-only and maintenance-only, and the \
         values written come from the batch's own UPDATE, not from a caller.",
    ),
    (
        "privatization.rs",
        "record_edge_holds_conn",
        "WRITE (INSERT) of `privatization_audit` rows recording the declared edges (migration \
         260) a batch's re-meet kept off their endpoints' meet. Same table and argument as \
         `record_item_audit_conn`: the audit trail is append-only and maintenance-only, and the \
         rows written come from `recompute_boundary_meet_conn`'s own result, not from a caller.",
    ),
    (
        "privatization.rs",
        "restore_plan_workflows_conn",
        "WRITE of `workflows` tenancy back to the pre-image an `item.apply` audit row recorded: \
         this plan's own, or an earlier plan's whose revert had to leave the row private over a \
         claim this run put back. Plus an `item.revert` audit row each. Only rows still carrying \
         the target group's stamp are restored, the rule `restore_claims_conn` follows; a viewer predicate \
         would narrow a revert to what somebody can already see. Runs in the revert handler's \
         maintenance transaction once every claim is back.",
    ),
    (
        "privatization.rs",
        "dispatch_superseded_conn",
        "READ of one plan's `plan.dispatch` audit rows, for the job handler's maintenance \
         transaction: was the plan dispatched again after the dispatch this job carries. Returns \
         one boolean and no ids. A viewer predicate would hide the newer dispatch and let the \
         older job decide the plan's state.",
    ),
    (
        "privatization.rs",
        "revertible_plan_items_conn",
        "Row LOCK and a sort of the plan's own done items, for the revert's maintenance \
         transaction. It decides which claims `restore_claims_conn` may write back, from the \
         append-only audit and not from a value anybody can see, and returns ids only. A viewer \
         predicate would drop a claim from every one of its three lists, so the revert would \
         neither restore it nor report that it was left.",
    ),
    (
        "privatization.rs",
        "classify_reverts_conn",
        "The READ half of `revertible_plan_items_conn`, for that function and for \
         `revert_meets_plaintext_count_conn`, which takes its count. Same maintenance connection \
         and the same reason.",
    ),
    (
        "privatization.rs",
        "restore_claims_conn",
        "WRITE of `claims.visibility` and `claims.owner_group_id`, restoring the values the freeze \
         captured. Same argument as `restrict_claims_conn` and one addition: it sets \
         `epigraph.allow_declassify` for the transaction, which migration 074's own comment names \
         'the admin declassification surface'. It restores a value the database recorded rather \
         than one a caller supplied, and the sealed arm of that guard has no override and is not \
         reachable from here.",
    ),
    (
        "privatization.rs",
        "recompute_boundary_meet_conn",
        "WRITE of `edges` tenancy — the endpoint meet (§6.5.3), re-run after a batch. `edges` is \
         tenanted and takes no `Viewer` for `restrict_claims_conn`'s reason: the meet is computed \
         FROM the endpoints' stored tenancy through `epigraph_node_tenancy`, so a viewer-narrowed \
         read of the endpoints would compute a meet from rows it could see and stamp the rest \
         wrong.",
    ),
    (
        "privatization.rs",
        "give_back_boundary_meet_conn",
        "WRITE of `edges` tenancy: `recompute_boundary_meet_conn` for a plan's revert, on the same \
         maintenance transaction and for the same reason. The plans and the group come from the \
         job's own plan row.",
    ),
    (
        "privatization.rs",
        "remeet_conn",
        "The statement of `recompute_boundary_meet_conn` and `give_back_boundary_meet_conn`: \
         same table, same maintenance transaction and the same reason.",
    ),
    (
        "plan_kept_link.rs",
        "lock_edges_for_writes_conn",
        "`LOCK TABLE edges` in the mode a plan job's own writes take: it reads no row and returns \
         nothing.",
    ),
    (
        "plan_kept_link.rs",
        "record",
        "READ and row lock of `edges`, and WRITE of `plan_kept_links` (migration 546), on an apply \
         batch's maintenance transaction: which private links the batch may move that have a group \
         neither end is private to. A viewer predicate would leave such a link out, and the revert would \
         then not give it back.",
    ),
    (
        "plan_kept_link.rs",
        "settle",
        "WRITE of `edges` tenancy, narrowing, for the links `record` returned; same transaction \
         and `recompute_boundary_meet_conn`'s reason.",
    ),
    (
        "plan_kept_link.rs",
        "standing",
        "READ and row lock of `plan_kept_links` and their `edges` on a revert batch's maintenance \
         transaction; returns ids to the job only. Same reason as `record`.",
    ),
    (
        "plan_kept_link.rs",
        "others",
        "READ and row lock of `edges` on a revert batch's maintenance transaction; the rows go to \
         `settle` in the same job only. Same reason as `record`.",
    ),
    (
        "plan_kept_link.rs",
        "give_back",
        "WRITE of `edges` tenancy back to what `record` noted, never a value a caller supplied, for \
         the ids `standing` returned; same transaction.",
    ),
    (
        "plan_kept_link.rs",
        "note",
        "WRITE of `plan_kept_links` alone: how the links stand after `settle` or `give_back`.",
    ),
    (
        "privatization.rs",
        "plan_links_conn",
        "READ of `edges` ids on an apply batch's maintenance transaction, for the plan's audit \
         trail: which links are there, and public, before the batch moves their ends. A viewer predicate \
         would leave a link out of the record, and the revert would then not give it back.",
    ),
    (
        "privatization.rs",
        "record_public_links_conn",
        "WRITE (INSERT) of `privatization_audit` rows recording the links an apply batch took out \
         of public. Same table and argument as `record_item_audit_conn`; the ids come from \
         `plan_links_conn`, not from a caller.",
    ),
    (
        "privatization.rs",
        "sealed_item_count_conn",
        "READ of `claim_encryption` joined to `privatization_plan_items`, returning a COUNT and no \
         ids. It answers ops-F13's question — may this plan be reverted — and the count is the \
         number the 409 carries. Maintenance connection, because a filtered count would report \
         zero sealed items to a caller who cannot read them and permit a revert that then fails \
         `42501` mid-batch.",
    ),
    (
        "privatization.rs",
        "skipped_item_counts_conn",
        "READ of `privatization_plan_items`, GROUPed by skip reason, with a count of the ones whose \
         claim is public now. `item_state_counts_conn`'s argument: it serves the same block of \
         `GET /plans/:id` on the actor's STAMPED app connection, whose 087 policy scopes the items, \
         and it returns counts and no ids. The `claims` half counts public rows only, which every \
         session reads.",
    ),
    (
        "privatization.rs",
        "item_state_counts_conn",
        "READ of `privatization_plan_items`, GROUPed to `state -> count`. Serves `GET /plans/:id`'s \
         live-progress block, so it MUST be given the actor's STAMPED app connection: 087's policy \
         is what makes it a histogram of a plan the caller administers. It returns counts and no \
         entity ids either way, which is why a policy-filtered result is the right answer here and \
         a wrong one for `frozen_digest_conn` two entries up.",
    ),
    (
        "privatization.rs",
        "record_plan_audit_conn",
        "WRITE, append-only. `privatization_audit` is append-only by three independent controls \
         (082's trigger, its REVOKE, and the absence of an UPDATE or DELETE policy), so there is \
         nothing here that can rewrite history. An append has no rows to filter.",
    ),
    (
        "privatization.rs",
        "record_item_audit_conn",
        "WRITE, append-only, set-based. Reads `privatization_plan_items` and `claims` INSIDE the \
         INSERT so the audit row describes the rows at the end of the batch transaction rather \
         than what Rust believed at the start of it. Maintenance connection: a filtered read there \
         would silently write fewer audit rows than items processed.",
    ),
    (
        "privatization.rs",
        "load_audit_conn",
        "READ of `privatization_audit`, serving `GET /admin/privatization/audit`. MUST be the \
         actor's STAMPED app connection. Its tenancy is migration 083's `privatization_audit_read`, \
         which admits plan-level rows to an instance admin and entity-level rows only where the \
         caller administers the plan's target group — resolved through a sub-select over \
         `privatization_plans` that 087's policy filters in turn. Two policies deep, both \
         properties of the connection; on the maintenance connection this is the instance-wide \
         read FINAL-PLAN §6.5.8 argues against.",
    ),
    // NOTE: `create_followup_drift_plan_conn` was in this list and is NOT any
    // more. It now takes the bypass `&Viewer` so it can COMPUTE the follow-up
    // plan's `authors_losing_count` instead of asserting zero, which puts it
    // under `every_viewer_taking_repo_fn_that_runs_sql_spends_the_viewer`
    // instead — the stronger of the two lints. Removing it here is the exact
    // half of that change; this register is exact in both directions.
    (
        "privatization.rs",
        "enqueue_job_conn",
        "WRITE of `jobs`, on the connection that flipped the plan, so the state change and the \
         enqueue commit together. `jobs` has no `visibility` column; migration 077's `jobs_app` \
         policy is what gates it, and its `WITH CHECK` refuses `privatization_*` job types from the \
         app role. Returns the new job id and reads nothing.",
    ),
    (
        "privatization.rs",
        "applied_entity_ids_conn",
        "READ of `privatization_plan_items`, projecting the entity ids of items in \
         `state='applied'` as the drift rescan's seed set. This is the one function in the module \
         that hands a bare id list to a caller without an actor's viewer in sight; it is sound \
         because its single caller is a JOB HANDLER with no requesting principal, and the ids' only \
         destinations are `drift_ids`, a follow-up plan's frozen items and `privatization_audit` — \
         three FORCE-protected tables read back through a policy. Never a response body.",
    ),
    (
        "privatization.rs",
        "active_epoch_conn",
        "READ of `group_key_epochs`, returning ONE integer and no ids. That table carries neither \
         `visibility` nor `owner_group_id` — it is keyed on `group_id` and is not in migration \
         062's tier_a array — so there is no predicate a Viewer could be spent on. Its tenancy \
         backstop is migration 077 section 8's group_key_epochs policy, which selects on the \
         CONNECTION. The group whose epoch it resolves is the plan's own `target_group_id`, which \
         the caller has already been authorised against under FINAL-PLAN §6.6.",
    ),
    (
        "privatization.rs",
        "epoch_is_active_for_share_conn",
        "READ, with a share lock, of one `group_key_epochs` row, returning ONE boolean. Like \
         `active_epoch_conn` above: the table has no `visibility` and no owner column to spend a \
         Viewer on, and the group is the plan's own `target_group_id`, which the caller is \
         authorised against under §6.6.",
    ),
    (
        "privatization.rs",
        "plan_contains_conn",
        "READ of `privatization_plan_items`, projecting the INTERSECTION of a caller-supplied id \
         list with a plan's frozen set — so it returns only ids the caller already named, and can \
         disclose nothing the caller did not already hold. It is the check that a seal-commit \
         names only claims an operator actually approved. `privatization_plan_items` has no \
         `visibility` column; migration 087's read policy on the plan tables selects on the \
         CONNECTION, and the caller has already been authorised for this plan under §6.6.",
    ),
    (
        "privatization.rs",
        "record_seal_audit_conn",
        "WRITE, append-only, of `privatization_audit`, and the first writer of that table's \
         `before_sealed` / `after_sealed` columns. It appends one row per entity inside the same \
         transaction as the seal or unseal it attests to; there is no read whose result could \
         widen. `privatization_audit` carries no `visibility` column and is gated on the READ side \
         by migration 082's `privatization_audit_read` policy.",
    ),
    (
        "privatization.rs",
        "seal_commit_rows_conn",
        "READ of `claims`, `claim_versions` and `evidence` for the ids of one seal-commit, inside \
         its transaction and under its row locks. It feeds the digest comparison and the \
         completeness check of FINAL-PLAN §6.5.6 and is never returned to the caller. A \
         viewer-filtered answer is the failure it exists to prevent: rows narrowed to what the \
         actor can read would declare a commit complete while a version row the actor cannot see \
         keeps its plaintext. Its only caller is authorised under §6.6 for the plan whose frozen \
         item set bounds the id list.",
    ),
    (
        "privatization.rs",
        "require_ledger_proof_conn",
        "`seal_ledger::ledger_proof_refusal_conn`, below, as an error. Private to the repo.",
    ),
    (
        "privatization.rs",
        "seal_manifest_items_conn",
        "READ of `claim_versions` and `evidence` for claim rows its two callers already read: \
         `seal_manifest_page_conn`, which carries the bypass witness, and \
         `seal_commit_rows_conn`, above. Private to the repo.",
    ),
    (
        "privatization.rs",
        "unseal_manifest_items_conn",
        "READ of `claim_version_encryption` and `evidence_encryption`, ciphertext only, for claim \
         rows its two callers already read: `unseal_manifest_page_conn` and \
         `unseal_commit_rows_conn`, below. Private to the repo.",
    ),
    (
        "privatization.rs",
        "lock_claims_for_seal_conn",
        "LOCK of `claims` rows by id, projecting nothing. A viewer-filtered lock would leave a row \
         the seal is about to replace unlocked. The ids were checked against the plan's frozen \
         set by the caller, authorised under §6.6.",
    ),
    (
        "privatization.rs",
        "not_resealable_conn",
        "READ of `claims` and `claim_encryption`, projecting back ids the caller passed in, which \
         are items of a plan it is authorised for under §6.6. A viewer-filtered read would drop \
         exactly the claims it looks for: the ones another group owns now.",
    ),
    (
        "privatization.rs",
        "left_open_by_reseal_conn",
        "READ of `privatization_audit`, `privatization_plans`, `claims` and `claim_encryption`, \
         projecting ids the group's own plans opened for a re-seal and the group still owns. Its \
         callers are the re-seal job, which only counts them, and the manifests, for a plan their \
         caller is authorised for under §6.6. A filtered read would hide a claim still open.",
    ),
    (
        "privatization.rs",
        "sealed_for_another_group_conn",
        "READ of `claim_encryption`, which has no `visibility` column, projecting back ids the \
         caller passed in: the claims of a commit it is authorised for under §6.6 that hold \
         another group's ciphertext. Filtered to what the caller may read, it would drop exactly \
         those, and the commit would count them as done.",
    ),
    (
        "privatization.rs",
        "seal_holds_text_conn",
        "READ of one boolean about one claim id: whether it is sealed or due to be. Its callers are \
         the drain's embedding jobs, which have no principal, on a maintenance connection. A \
         filtered read would answer `false` for a claim it could not see, and its text would go to \
         the provider.",
    ),
    (
        "privatization.rs",
        "embedded_evidence_conn",
        "READ projecting back ids the caller passed in: the evidence rows of a commit it is \
         authorised for under §6.6, narrowed to the kind that is embedded. A row the caller \
         cannot read is restored by the commit all the same and is owed its vector.",
    ),
    (
        "privatization.rs",
        "reseal_check_due_conn",
        "READ of `groups.reseal_required_at` with `stale_epoch_seal_count_conn` and \
         `left_open_by_reseal_conn`, returning a BOOLEAN: whether to queue the re-seal check, \
         which measures again. A filtered count would call an unfinished re-seal finished.",
    ),
    (
        "privatization.rs",
        "previously_sealed_conn",
        "READ of `privatization_plan_items` and `privatization_audit`, projecting ids of the \
         plan's OWN frozen set. Neither table has a `visibility` column; both are gated on the \
         connection, and the caller is authorised for this plan under §6.6.",
    ),
    (
        "privatization.rs",
        "all_sealed_at_conn",
        "READ of `claim_encryption`, projecting one boolean about claims of a commit whose plan \
         the caller is authorised for under §6.6. It recognises a re-delivered commit.",
    ),
    (
        "privatization.rs",
        "seal_claims_conn",
        "WRITE, and the whole §6.5.4 mutation: it writes the three encryption tables and empties \
         `claims`, `claim_versions` and `evidence` of plaintext. Every one of those tables is in \
         migration 077's protected set, so the `WITH CHECK` on the \
         maintenance connection is the control, not a read predicate. It is bounded to the ids its \
         own first statement inserted, which is what makes the set that gains a ciphertext row and \
         the set that loses its plaintext the same set.",
    ),
    (
        "privatization.rs",
        "clusters_with_sealed_members_conn",
        "READ of `claim_clusters`, `claim_encryption` and `cluster_centroids`, projecting \
         `(cluster_run_id, cluster_id)` pairs and row counts only, no vector and no claim id. It \
         answers which clusters have a sealed member (backlog 06cdffaa), and a viewer-filtered \
         answer is the failure it exists to prevent: a cluster whose sealed member a viewer cannot \
         read would keep its centroid. `cluster_centroids` carries no tenancy and no policy; its \
         caller is the operator's one-off pass on the maintenance DSN.",
    ),
    (
        "privatization.rs",
        "centroids_above_their_members_conn",
        "READ of `cluster_centroids` and a count of `claim_clusters`, projecting `(cluster_run_id, \
         cluster_id, claim_count)`, no vector and no claim id. The count has to be of every \
         member: a viewer-filtered one would report clusters that lost nobody. \
         `cluster_centroids` carries no tenancy and no policy; its caller is the operator's \
         one-off pass on the maintenance DSN.",
    ),
    (
        "privatization.rs",
        "delete_centroids_above_their_members_conn",
        "WRITE: DELETEs the `cluster_centroids` rows `centroids_above_their_members_conn` reports, \
         with the same condition text. Called by the operator's one-off pass under `--apply`.",
    ),
    (
        "privatization.rs",
        "delete_clusters_with_sealed_members_conn",
        "WRITE: DELETEs the `cluster_centroids` and `claim_clusters` rows of the clusters \
         `clusters_with_sealed_members_conn` reports, with the same CTE text. Called by \
         `seal_claims_conn` (step 2c) inside the seal's maintenance transaction, bounded to the \
         claims it sealed, and by the operator's one-off pass under `--apply`. A viewer has no \
         predicate to contribute: the rows describe an aggregate that includes a sealed member, \
         whoever can read the other members.",
    ),
    (
        "privatization.rs",
        "unseal_manifest_page_conn",
        "READ of `claim_encryption`, `claim_version_encryption` and `evidence_encryption`, which \
         carry `group_id` but no `visibility`, and whose projection is CIPHERTEXT bound to a key \
         the server does not hold. There is no plaintext for a predicate to protect. Their tenancy \
         backstop is migration 077's `enc` policy loop, which selects on the CONNECTION; the \
         authority for knowing WHICH claims are sealed is §6.6's, checked in the route.",
    ),
    (
        "seal_ledger.rs",
        "ledger_rows_conn",
        "READ of the `provenance_log` rows a seal covers: those about the claims named and about \
         their evidence that the claim's owner group holds. Reached only through \
         `seal_manifest_items_conn`, whose entry gives the authority: the admin of a seal plan \
         encrypts every such row, so a viewer's predicate must not narrow the set.",
    ),
    (
        "seal_ledger.rs",
        "ledger_proof_refusal_conn",
        "READ of whether any `provenance_log` row is about the claims of a seal, one bit that \
         decides if the server must sign, plus the public keys of the server's own signer. Its \
         callers are the seal, its manifest and a re-seal, each authorised for those claims.",
    ),
    (
        "seal_ledger.rs",
        "verify_carried_conn",
        "READ of the signer and seal time of the claims an unseal is about to restore, and of \
         whether they have a sealed ledger row. Called only by `unseal_claims_conn` in its \
         maintenance transaction, bounded to claims sealed for its group; it returns only a \
         refusal.",
    ),
    (
        "seal_ledger.rs",
        "seal_ledger_rows_conn",
        "WRITE: puts the rows `ledger_rows_conn` serves in their sealed form. Called only by \
         `seal_claims_conn`, bounded to the claims it sealed, in its maintenance transaction; \
         migration 519's trigger admits the change only for a sealed record.",
    ),
    (
        "seal_ledger.rs",
        "restore_ledger_rows_conn",
        "WRITE: puts back the rows an unseal carries, bounded to the claims it restored, and \
         refuses when a sealed row of those claims is left. Called only by `unseal_claims_conn` in \
         its maintenance transaction. It returns nothing a viewer could be shown.",
    ),
    (
        "privatization.rs",
        "unseal_claims_conn",
        "WRITE, and the widest one in this module: it writes CLIENT-SUPPLIED plaintext into \
         `claims`, `claim_versions` and `evidence`. The maintenance connection is why it can write \
         at all, so 077's `WITH CHECK` is not the constraint on WHAT it writes and must not be \
         cited as one. What bounds it is, in order: the caller proves every claim id is a frozen \
         item of the plan whose target group §6.6 authorised the actor over; the head UPDATE \
         additionally requires a `claim_encryption` row bound to THAT group, so a claim sealed \
         under another group's key is unreachable; the version and evidence UPDATEs carry the \
         parent claim id through the `unnest` and match on it, so a row id is addressable only \
         through the claim it belongs to; and the ciphertext DELETEs are keyed on what was \
         restored, so an incomplete commit strands a ciphertext row rather than destroying the \
         only remaining copy of a plaintext. The server cannot check the plaintext it is handed — \
         it holds no key — so these predicates are the whole of the protection.",
    ),
    (
        "privatization.rs",
        "unseal_commit_rows_conn",
        "READ of `claim_encryption`, `claim_version_encryption` and `evidence_encryption`: \
         ciphertext only, for claim ids the caller already named and only where the row is bound \
         to the plan's target group. The unseal-commit digests it and compares the digest, and \
         returns none of it. Its caller has already passed §6.6 and plan membership; there is no \
         plaintext here for a viewer predicate to narrow, and the group binding is an explicit \
         argument.",
    ),
    (
        "privatization.rs",
        "key_check_row_conn",
        "READ of `claim_encryption` joined to `claims`, `privatization_audit` and \
         `privatization_plans`: one claim id and its content CIPHERTEXT, sealed for the plan's \
         target group and still owned by it. Served by the unseal manifest to an admin of that \
         group (§6.6), who may read the group's claims; the server cannot decrypt it.",
    ),
    (
        "privatization.rs",
        "stale_epoch_seal_count_conn",
        "READ of the three encryption tables and `group_key_epochs`, returning ONE integer and no \
         ids. It answers §6.7 point 3's completion question — are any of this group's ciphertext \
         rows still bound to a retired epoch — for a JOB HANDLER that has no requesting principal. \
         A count narrowed to a viewer's own groups would answer zero for the operator who most \
         needs the real number.",
    ),
    (
        "privatization.rs",
        "clear_reseal_required_conn",
        "WRITE of one column on one `groups` row, and the ONLY writer of `reseal_required_at` back \
         to NULL. `groups` carries no `visibility`; migration 077 section 7's groups_tenancy policy \
         is its control and selects on the CONNECTION. Its single caller is the reseal job handler, \
         which calls it only after `stale_epoch_seal_count_conn` has returned zero on the same \
         transaction.",
    ),
    (
        "security_event.rs",
        "log_conn",
        "WRITE, append-only, of `security_events`. The connection is a parameter so the event and \
         the plan state flip it attests to commit in ONE transaction: FINAL-PLAN §6.5.5's sixth \
         re-validation condition compares the two, and an event written on a separate pool \
         connection can commit while the flip rolls back. No `RETURNING`, because PostgreSQL \
         applies the SELECT policy to a `RETURNING` projection and an event about another \
         principal would be refused while the identical bare INSERT succeeds.",
    ),
    (
        "security_event.rs",
        "connection_origin_conn",
        "READ of no table at all: `host(inet_client_addr())` and the session's \
         `application_name`, the server's view of the CONNECTION it runs on. There is nothing to \
         filter, so no viewer. Its callers are `epigraph-operator` verbs (the client \
         verbs, `restrict-claims`, `withdraw-claims`, the workflow verbs and others), on the \
         maintenance connection, for their own audit records.",
    ),
    (
        "security_event.rs",
        "correlation_is_attributed_to_conn",
        "READ of `security_events`, returning a BOOLEAN and no rows. It is the machine form of \
         FINAL-PLAN §6.5.5's sixth condition. MUST be the maintenance connection: migration 077's \
         `security_events_read` is keyed on the session principal and a job handler has none, so on \
         an app connection it answers `false` for every correlation id and the handler refuses \
         every plan. It fails CLOSED in both directions — a missing row and a wrong agent are the \
         same answer.",
    ),
    (
        "write_record.rs",
        "append",
        "WRITE, append-only (backlog 49efaec1): the module-private step of the five below that \
         appends the `provenance_log` row, under a SAVEPOINT. Returns only why a row was refused.",
    ),
    (
        "write_record.rs",
        "append_or_log",
        "WRITE, append-only (backlog 49efaec1): `append`, with a refusal logged. Returns nothing.",
    ),
    (
        "write_record.rs",
        "claim_created",
        "WRITE, append-only (backlog 49efaec1): the `provenance_log` row of a claim the caller has \
         just inserted in the same transaction. Returns nothing.",
    ),
    (
        "write_record.rs",
        "claim_patched",
        "WRITE, append-only (backlog 49efaec1): as `claim_created`, for a claim the caller has just \
         patched. The before and after values it stores are the ones the caller's own patch \
         returned. Returns only why the row was refused.",
    ),
    (
        "write_record.rs",
        "edge_created",
        "WRITE, append-only (backlog 49efaec1): the `edge.added` event and the `provenance_log` row of \
         an edge the caller has just inserted in the same transaction, through \
         `publish_or_log_conn` and `append_conn`, each under a SAVEPOINT. Returns nothing.",
    ),
    (
        "write_record.rs",
        "edge_patched",
        "WRITE, append-only (backlog 49efaec1): as `edge_created`, for an edge the caller has just \
         patched. Returns nothing.",
    ),
    (
        "write_record.rs",
        "edge_deleted",
        "WRITE, append-only (backlog 49efaec1): as `edge_created`, for an edge the caller has just \
         retracted. Returns nothing.",
    ),
    (
        "provenance.rs",
        "append_conn",
        "WRITE, append-only, into `provenance_log`. It records who authorised a write that the \
         caller has already performed in the same transaction; there is no read whose result could \
         widen.",
    ),
    // ---------------------------------------------------------------------
    // Surfaced by the SIGNATURE selector, not by any change to these
    // functions. Every entry below already existed and already took a
    // `&mut PgConnection` without a `Viewer`; the previous name-suffix rule
    // simply did not look at them. Each was read individually for this
    // register.
    // ---------------------------------------------------------------------
    (
        "agent.rs",
        "ensure_for_client",
        "WRITE, plus the two lookups it needs. Locks one `oauth_clients` row `FOR UPDATE`, may \
         adopt an existing `agents` row by public key, and links the two. Neither table is \
         tenancy-partitioned: `oauth_clients` has no `visibility` and no `owner_group_id` at all, \
         and `agents` is deliberately `USING (true)` under migration 077 because authorship has to \
         render on a public claim. The PII on `agents.properties` is narrowed by the repo-layer \
         projection in `public_profile`, which this function does not use and does not return. \
         The adoption lookup reads the candidate's `display_name`, `orcid` and `llm_model` marker \
         only to REFUSE adopting a computable-key row (backlog 55fba366); none of it is returned.",
    ),
    (
        "agent.rs",
        "ensure_personal_group",
        "WRITE, idempotent, of one `groups` row via `epigraph_ensure_personal_group`. `groups` \
         carries no `visibility`; migration 077 section 7's groups_tenancy policy is its control \
         and selects on the CONNECTION. It resolves a NAMED agent's own personal group and returns \
         only that group's id — the agent id is the caller's input, so no row the caller did not \
         already name can come back.",
    ),
    (
        "agent.rs",
        "operator_actor",
        "READ through migration 107's `epigraph_operator_actor` SECURITY DEFINER function, not of \
         a table. It must answer on an UNSTAMPED epigraph_app session (brief constraint 4: a \
         viewer-gated read there is blind and turns read-then-mint into re-mint), so a Viewer \
         would be the wrong control. It returns only (operator agent id, operator personal group \
         id) for the NAMED agent — the operator relationship is public through the OPERATED_BY \
         edge (agent endpoints stamp ('public', world) in 070/072) and a personal group's id \
         derives from the public `did:epigraph:personal:<agent>` key; 107 section 5 records the \
         one liveness bit it adds.",
    ),
    (
        "agent.rs",
        "delegated_principal_conn",
        "`delegated_principal_pool`'s one statement (the delegated run token's liveness check) \
         on a transaction the caller holds, so a write does not take a second pool connection \
         for it (backlog bdc96181). Every read is an app-executable SECURITY DEFINER \
         (`epigraph_operator_actor`, `epigraph_author_binding`, `epigraph_human_of`, \
         `epigraph_live_memberships`) answering about the NAMED delegator and principal, not a \
         table read a viewer could narrow; the delegator stamp it needs is undone by a rolled-back \
         savepoint.",
    ),
    (
        "agent.rs",
        "operator_actor_for_act",
        "`operator_actor` (the same definer read, same reason) preceded by migration 107's link \
         advisory lock in shared mode, so an act that grants authority on the answer is \
         serialised against a link retire (backlog 9a5bc055). The lock is a function call, not a \
         table read; nothing here is viewer-filtered.",
    ),
    (
        "agent.rs",
        "operator_of_author",
        "READ through migration 107's `epigraph_operator_of_author` SECURITY DEFINER function; \
         same reason as `operator_actor`. It returns only (operator agent id, operator personal \
         group id, retired) for the NAMED agent.",
    ),
    (
        "agent.rs",
        "human_of",
        "READ through migration 149's `epigraph_human_of` SECURITY DEFINER function; same \
         reason as `operator_actor`. It returns one id (the human the NAMED agent acts for) \
         or NULL.",
    ),
    (
        "agent.rs",
        "operates_agents",
        "READ through migration 107's `epigraph_operates_agents` SECURITY DEFINER function; \
         same reason as `operator_actor`. It returns one boolean for the NAMED agent (does any \
         link name it as operator), used only to REFUSE an HTTP listener's signer.",
    ),
    (
        "agent.rs",
        "link_operator",
        "WRITE through migration 107's `epigraph_link_operator` SECURITY DEFINER function, which \
         is EXECUTE-able by epigraph_maintenance only; the CONNECTION's privilege is the \
         authorisation (an epigraph_app connection gets 42501), so there is nothing for a Viewer \
         to filter. Returns only the outcome of the named (agent, operator) link.",
    ),
    (
        "agent.rs",
        "link_retired_agent",
        "WRITE through migration 107's `epigraph_link_retired_agent` SECURITY DEFINER function, \
         EXECUTE-able by epigraph_maintenance only, exactly as `link_operator`: the CONNECTION's \
         privilege is the authorisation, so there is nothing for a Viewer to filter. Returns only \
         the outcome of the named (agent, operator) retired link.",
    ),
    (
        "agent.rs",
        "link_retired_shared_signer",
        "WRITE through migration 116's `epigraph_link_retired_shared_signer` SECURITY DEFINER \
         function (batch HTTP-id), EXECUTE-able by epigraph_maintenance only, exactly as \
         `link_retired_agent`: the CONNECTION's privilege is the authorisation, so there is \
         nothing for a Viewer to filter. Returns only the outcome of the named (agent, operator) \
         retired link.",
    ),
    (
        "agent_identity.rs",
        "register",
        "WRITE through migration 161's `epigraph_register_agent_identity` SECURITY DEFINER \
         function, EXECUTE-able by the `epigraph_identity_attestor` role ONLY (PUBLIC, \
         epigraph_app and its owner revoked): the CONNECTION's role is the authorisation, \
         precisely because a session principal is forgeable, so there is nothing for a Viewer \
         to filter. Writes agents, agent_succession, agent_prompt_snapshots, \
         agent_prompt_snapshot_parts, agent_prompt_blobs, agent_keys and an inherited link; returns only the outcome for the \
         named identity.",
    ),
    (
        "agent_identity.rs",
        "reconcile_snapshot_document",
        "READ through migration 424's `epigraph_agent_prompt_stored_frame` SECURITY DEFINER \
         function, EXECUTE-able by the `epigraph_identity_attestor` role ONLY (PUBLIC and its \
         owner revoked): the CONNECTION's role is the authorisation, as for `register`, whose \
         first step it is. Returns the agent_prompt_blobs frame stored under a key the caller \
         names (the byte comparison with the caller's frame is no access limit; the attestor has \
         no SELECT on agent_prompt_snapshots to enumerate keys); blobs carry no tenancy column, \
         so there is nothing for a Viewer to filter.",
    ),
    (
        "agent_identity.rs",
        "prompt_history",
        "READ through migration 161's `epigraph_agent_prompt_history` SECURITY DEFINER function, \
         the only reader of agent_prompt_snapshots / agent_prompt_snapshot_parts / \
         agent_prompt_blobs / agent_succession \
         (FORCE RLS, no application policy). It gates on the SESSION principal itself (the \
         agent's operator or an admin, else AID06) and withholds content of lineage members \
         the principal does not operate, so the caller's stamped connection is what is spent; \
         a Viewer splice has no tenancy column to act on.",
    ),
    (
        "agent_identity.rs",
        "prompt_history_page",
        "READ through migration 268's `epigraph_agent_prompt_history_meta` SECURITY DEFINER \
         function: 161's gate on the SESSION principal (operator or admin, else AID06) and 161's \
         walk and per-member `readable` mark, returning only keys and metadata (it never reads \
         agent_prompt_blobs), one keyset page at a time; it reads strictly less than \
         `prompt_history` and a Viewer splice has no tenancy column to act on.",
    ),
    (
        "agent_identity.rs",
        "prompt_history_blob",
        "READ through migration 276's `epigraph_agent_prompt_history_blob` SECURITY DEFINER \
         function: 161's gate on the SESSION principal (operator or admin, else AID06) and 161's \
         walk and per-member `readable` mark, returning the one file a readable member's snapshot \
         names and fetching no other blob: a subset of what `prompt_history` returns to the same \
         caller, so a Viewer splice has no tenancy column to act on.",
    ),
    (
        "agent.rs",
        "require_bound_author",
        "CHECK through migration 122's `epigraph_require_bound_author` SECURITY DEFINER \
         function, not a table read: it returns nothing and raises OPL01 for an unbound author. \
         It must answer on an UNSTAMPED epigraph_app session (it runs inside \
         `default_decl_for_author`, before any stamp), exactly as `operator_actor`, so a Viewer \
         would be the wrong control.",
    ),
    (
        "agent.rs",
        "require_operator_scope",
        "CHECK through migration 122's `epigraph_require_operator_scope` SECURITY DEFINER \
         function: returns nothing, raises OPL02 when a linked agent's operator does not write \
         the NAMED group. Same reason as `require_bound_author`.",
    ),
    (
        "claim_visibility.rs",
        "session_may_own_in",
        "CHECK of the session itself: `row_security_active`, `epigraph_bypass` and whether the \
         NAMED group is in the stamp's own `epigraph_writable_groups`. One boolean, no table \
         read, so a Viewer has nothing to filter.",
    ),
    (
        "agent.rs",
        "require_writer_authority",
        "CHECK through migration 122's `epigraph_require_bound_writer`, \
         `epigraph_require_writer_scope` and `epigraph_require_attributable` SECURITY DEFINER \
         functions: returns nothing, raises OPL01 / OPL02 for the NAMED author, writer and \
         group. It runs on the shared system agent's stamped transaction to bind the real \
         caller, whose own Viewer is not the stamp; same reason as `require_bound_author`.",
    ),
    (
        "agent.rs",
        "require_submit_scopes",
        "CHECK through migration 370's `epigraph_require_session_agent_scope` SECURITY DEFINER \
         function: returns nothing, raises the row doors' own refusal for the stamped principal \
         in the NAMED group. Reads no corpus row, so a Viewer has nothing to filter.",
    ),
    (
        "agent.rs",
        "author_naming",
        "CHECK through migration 122's `epigraph_operator_binding_armed` / `_enforced` and \
         149's `epigraph_human_of` SECURITY DEFINER functions: the binding facts of the NAMED \
         writer and author, never a group or a corpus row. It runs before the packet path's \
         visibility resolution, on an unstamped connection of the write's pool (the valve is \
         that connection's setting), so a Viewer would be the wrong control; same reason as \
         `require_bound_author`.",
    ),
    (
        "agent.rs",
        "author_binding",
        "READ through migration 122's `epigraph_author_binding` SECURITY DEFINER function; same \
         reason as `operator_actor`. It returns one label ('live_link' / 'human_operator' / \
         'client_allowlist' (migration 149) / NULL) for the NAMED agent; 122 section 5 records \
         the one bit it adds (human-ness), and 149 one more (allowlisted-ness).",
    ),
    (
        "agent.rs",
        "operator_binding_enforced",
        "READ through migration 122's `epigraph_operator_binding_enforced` SECURITY DEFINER \
         function: one boolean about the DATABASE (armed) and the SESSION (its valve setting), \
         no row of any tenant.",
    ),
    (
        "agent.rs",
        "public_key_if_signer",
        "READ of `agents`, projecting `public_key` for one id already held by the caller, and only \
         where `key_kind = 'ed25519'`. `agents` is deliberately not tenancy-partitioned — \
         migration 077's policy on it is `USING (true)` with its own `VISIBILITY-EXEMPT` marker, \
         because authorship must render on a public claim. The `key_kind` filter is itself the \
         narrowing this function exists for: it is what signature verification calls so that a \
         derived OAuth placeholder's bytes can never be mistaken for a signer's key.",
    ),
    (
        "claim.rs",
        "default_decl_for_author",
        "Runs NO SQL of its own. It wraps `personal_group_of` — registered immediately below, and \
         subject to this same lint — in a `TenancyDecl` for a named agent. Registered rather than \
         skipped: this lint has no delegating-wrapper exception today, and adding one would widen \
         what it cannot see in the same change that widens what it can. A register row is a \
         visible diff; a new skip rule is not.",
    ),
    (
        "claim.rs",
        "personal_group_of",
        "READ of `groups` by the deterministic `did:epigraph:personal:<agent_uuid>` key, falling \
         back to `AgentRepository::ensure_personal_group` when absent. `groups` carries no \
         `visibility` column; migration 077 section 7's groups_tenancy policy is its control and \
         selects on the CONNECTION. The agent id is the caller's own input and one group id is the \
         entire result, so there is no set a predicate could narrow.",
    ),
    (
        "claim.rs",
        "create_with_tx",
        "WRITE path into `claims` (LEGACY content-hash dedup), plus the dedup SELECT that is part \
         of the mutation. Migration 077's `WITH CHECK` rather than a read predicate is the \
         control, exactly as for the `*_conn` writes above. The dedup read already carries its own \
         `VISIBILITY-EXEMPT` marker in the SQL; note that marker is INERT for \
         `the_exemption_set_is_exactly_what_was_reviewed`, which inspects only viewer-taking \
         functions, and this one takes no viewer.",
    ),
    (
        "claim.rs",
        "create_strict",
        "WRITE into `claims`, a single INSERT with an explicit `visibility` and `owner_group_id` \
         supplied by the caller's `TenancyDecl`. It is the D1-compliant creation path: ownership \
         is a required argument rather than a column default, and migration 077's `WITH CHECK` is \
         what refuses a declaration the writer may not make. `RETURNING` projects back only the \
         row this statement just inserted.",
    ),
    (
        "claim.rs",
        "create_strict_signed",
        "WRITE into `claims`: `create_strict`'s INSERT plus the `signature` / `signer_id` columns \
         (batch H-b, D1-sig). Same explicit `TenancyDecl`, same 077 `WITH CHECK`, and `RETURNING` \
         projects back only the row this statement just inserted; `create_strict` delegates to it.",
    ),
    (
        "claim.rs",
        "tenancy_on_session_conn",
        "READ of `claims` (`id, visibility, owner_group_id` only) for ids the caller already \
         holds, with row security on the CONNECTION as the only filter, deliberately: the \
         question is what the connection's own stamp can see, not what a viewer can. Its one \
         caller is a declared-tenancy workflow ingest, on its system-agent stamped transaction, \
         asking about the claims it reused before it writes an edge to any of them; an id \
         missing from the answer exists but is invisible to the stamp and refuses the ingest. \
         The answer is never returned to a caller (the caller-filtered read is \
         `tenancy_of_conn`, which takes a viewer). The claim visibility controls add two \
         callers of the same shape, each on its caller-STAMPED transaction and each about ids \
         it already holds: `ClaimRepository::write_tenancy_report` (below) and MCP \
         `resolve_backlog_item`'s read of the original it resolves.",
    ),
    (
        "claim_visibility.rs",
        "writable_teams",
        "READ through migration 206's app-callable definer `epigraph_writable_teams(agent)`: \
         the TEAM groups one agent may write into (own writer/admin membership or its live \
         human's, D-V3). Group ids about the agent, no corpus row and no `visibility` column. \
         Since migration 346 the definer answers only the connection's principal (the agent \
         itself or its live operator) or a maintenance session; that gate, not a viewer, is \
         the control.",
    ),
    (
        "claim_visibility.rs",
        "writable_teams_as_self",
        "READ through the same definer as `writable_teams`, for a write's AUTHOR asked as its \
         own principal: it stamps the author for the one read inside a transaction or \
         savepoint it always rolls back, so the connection's principal is unchanged after it \
         (migration 346). Group ids about the author, no corpus row and no `visibility` \
         column, so there is nothing for a viewer to narrow.",
    ),
    (
        "claim_visibility.rs",
        "default_group_of",
        "READ through 206's definer `epigraph_default_group(agent)`: one group id \
         (`agents.default_group_id`, else the live human's). A preference about the agent, not \
         a corpus row; validated by the caller against `writable_teams`.",
    ),
    (
        "claim_visibility.rs",
        "human_default_group_of",
        "READ through 206's definer `epigraph_default_group` applied to 149's app-callable \
         definer `epigraph_human_of(agent, true)`: one group id, the live human's \
         `agents.default_group_id`. A preference about the agent's human, not a corpus row; \
         validated by the caller against `writable_teams` (D-V1's second link).",
    ),
    (
        "claim_visibility.rs",
        "default_private_of",
        "READ through 209's definer `epigraph_default_private(agent)`: one boolean, the agent's \
         own private default. A preference about the agent, not a corpus row.",
    ),
    (
        "claim_visibility.rs",
        "human_default_private_of",
        "READ through 209's definer `epigraph_default_private` applied to 149's app-callable \
         definer `epigraph_human_of(agent, true)`: one boolean, the live human's private default. \
         A preference about the agent's human, not a corpus row.",
    ),
    (
        "claim_visibility.rs",
        "resolve_visibility_choice",
        "Composes `writable_teams`, `default_group_of`, `human_default_group_of`, \
         `default_private_of` and `human_default_private_of` (all definers) into the write-time \
         visibility decision for one author. Reads no corpus row; the decision is enforced by \
         the claims trigger and policies on the WRITE's stamped transaction.",
    ),
    (
        "claim_visibility.rs",
        "resolve_write_decl",
        "`default_decl_for_author` (the home group, definer answer) plus \
         `resolve_visibility_choice`. Declares a write's tenancy; reads no corpus row.",
    ),
    (
        "claim_visibility.rs",
        "write_tenancy_report",
        "READ of ONE claim's `visibility, owner_group_id` through `tenancy_on_session_conn`, for \
         the id the same request just wrote or matched, on that write's caller-STAMPED \
         transaction (API create_claim_core and submit_packet, MCP claim_tenancy_report): \
         row security on the stamped connection is the filter, and only the caller's own \
         claim's tenancy is reported back to it.",
    ),
    (
        "claim_visibility.rs",
        "clear_author_outcomes_conn",
        "SETs migration 476's transaction-local report setting to empty before a widening act, \
         so that the act's own answer is what is read. Reads and writes no table.",
    ),
    (
        "claim_visibility.rs",
        "author_outcomes_conn",
        "READ of migration 476's transaction setting, the ids the widening act that just ran on \
         this transaction reported, and of `agents.display_name` for the author records it \
         widened. `agents` has no `visibility` column; its row security on the act's \
         caller-STAMPED transaction leaves out a group's record the caller may not read. \
         `epigraph_engine::visibility_act::apply` is the only caller.",
    ),
    (
        "claim_visibility.rs",
        "author_report",
        "The shared body of `author_outcomes_conn` and `narrowed_author_outcomes_conn`, private \
         to the repo; what each says of its setting holds here.",
    ),
    (
        "claim_visibility.rs",
        "narrowed_author_outcomes_conn",
        "As `author_outcomes_conn`, for the narrowing that just ran on this transaction and \
         migration 516's setting. `epigraph_engine::visibility_act::narrow_claims` is the only \
         caller.",
    ),
    (
        "claim_visibility.rs",
        "act_report",
        "The shared body of `author_report` and `narrowed_document_outcomes_conn`, private to the \
         repo: a READ of a transaction setting, no table.",
    ),
    (
        "claim_visibility.rs",
        "narrowed_document_outcomes_conn",
        "READ of migration 570's transaction setting, the documents the narrowing that just ran on \
         this transaction reported; no table is read. `epigraph_engine::visibility_act::\
         narrow_claims` is the only caller.",
    ),
    (
        "claim_visibility.rs",
        "set_agent_default_conn",
        "WRITE through 209's definer `epigraph_set_agent_default_group` on a STAMPED \
         transaction: one agent's `default_group_id` / `default_private`, authority decided in the \
         body from the stamped principal (the agent itself, or its registered live human operator \
         through a live, non-retired operator link; VIS01 / VIS02 / VIS05), audited. The viewer \
         is spent on the stamp.",
    ),
    (
        "agent_disclosure.rs",
        "disclosure",
        "untenanted `agents` (077 `agents_identity` USING (true)); the decision is migration \
         309's `epigraph_agent_disclosure`, which reads the STAMPED session (principal, groups, \
         bypass, elevation) as its audience. A viewer argument would only invite a call on a \
         connection stamped from someone else; an unstamped call is the anonymous outsider.",
    ),
    (
        "agent_disclosure.rs",
        "names",
        "untenanted `agents`; the name leaves the database only through `CASE WHEN d.named`, \
         decided by migration 309's `epigraph_agent_disclosure` on the STAMPED session. The \
         one output reader of another agent's `display_name`; an unstamped call hides more.",
    ),
    (
        "agent_disclosure.rs",
        "redact_authored_edges",
        "reads no table: strips the spelling of a name from every agent `authored` edge the \
         caller already read under its viewer's splice, unless the STAMPED session is \
         privileged (`epigraph_bypass()` / `epigraph_is_elevated()`); reads no edge itself.",
    ),
    (
        "agent_disclosure.rs",
        "session_is_privileged",
        "reads no table: whether the STAMPED session is privileged (`epigraph_bypass()` / \
         `epigraph_is_elevated()`), the audience shown an author's identity edge keys; \
         returns no row of any table.",
    ),
    (
        "agent_disclosure.rs",
        "names_for_audience",
        "untenanted `agents`; for a stored Atlas document the audience is the MAP's (the public \
         outsider, or one team's members), passed to 309's explicit-audience core, which only \
         the maintenance session the builder holds may EXECUTE. Never the building session.",
    ),
    (
        "agent.rs",
        "set_profile_visibility_conn",
        "WRITE through 310's definer `epigraph_set_profile_visibility` on a STAMPED \
         transaction: the session principal's OWN `profile_visibility`, never an argument's; \
         only a human principal may (PVS01 / PVS05), audited. The viewer is spent on the stamp.",
    ),
    (
        "claim_visibility.rs",
        "publicize_conn",
        "WRITE through 206's definer `epigraph_publicize_claims` on a STAMPED transaction: the \
         definer classifies every id against the session's own readable groups (an unreadable \
         id is `not_found`) and the principal's live admin memberships, all or nothing, and \
         audits. The viewer is spent on the stamp.",
    ),
    (
        "claim_visibility.rs",
        "share_with_team_conn",
        "WRITE through 206's definer `epigraph_share_claims_with_team` on a STAMPED \
         transaction: as `publicize_conn`, classified against the session's readable groups, \
         the principal's home group and its writable teams, all or nothing, audited.",
    ),
    (
        "claim_visibility.rs",
        "lock_for_share_conn",
        "LOCK through 479's definer `epigraph_lock_claims_for_share` on a STAMPED transaction: \
         the claims `share_with_team_conn` locks, for the calls it could admit, and of the ids \
         the caller passes those the session's own groups read. It answers nothing.",
    ),
    (
        "claim_visibility.rs",
        "lock_share_home_group_conn",
        "LOCK, on the widening act's own caller-STAMPED transaction: the advisory lock 456's \
         definer takes, keyed by the session principal's own home group. Returns nothing and \
         reads no claim; the viewer is spent on the stamp.",
    ),
    (
        "claim_visibility.rs",
        "narrow_conn",
        "WRITE through 396's definer `epigraph_narrow_claims` on a STAMPED transaction: the \
         definer classifies every id against the session's own readable groups (an unreadable \
         id is `not_found`), the principal's personhood, authorship and memberships, and the \
         window of its own audited acts, all or nothing, audited. The viewer is spent on the \
         stamp.",
    ),
    (
        "claim_visibility.rs",
        "note_links_before_take_back_conn",
        "READ of link ids through 545's definer `epigraph_links_before_take_back` on a STAMPED \
         transaction, returning nothing: the definer keeps them, hashed, for the take-back that \
         follows on the same transaction, and reads only at ends the session's own groups read.",
    ),
    (
        "workflow_visibility.rs",
        "share_rows_conn",
        "WRITE through 524's definer `epigraph_share_workflow_rows` on a STAMPED transaction: \
         the definer finds the lineages among the rows the session reads (an unreadable id is \
         `not_found`), decides on the principal's own memberships as the claim share does, \
         moves a lineage whole or not at all, and audits. The viewer is spent on the stamp.",
    ),
    (
        "workflow_visibility.rs",
        "publicize_rows_conn",
        "WRITE through 568's definer `epigraph_publicize_workflow_rows` on a STAMPED \
         transaction: as `share_rows_conn`, for a live admin of the rows' group, and only once \
         every plan claim the session reads is public. The viewer is spent on the stamp.",
    ),
    (
        "workflow_visibility.rs",
        "return_rows_conn",
        "WRITE through 524's definer `epigraph_return_workflow_rows` on a STAMPED transaction: \
         as `share_rows_conn`, and only for the principal's own audited share. The viewer is \
         spent on the stamp.",
    ),
    (
        "claim_visibility.rs",
        "preview_publicize_conn",
        "CLASSIFY through 206's definer `epigraph_publicize_claims` on a STAMPED transaction, \
         never acting (backlog 02d9e9a1): `preview_conn` adds one id that names no claim, so \
         the definer returns its classification before it writes, inside a savepoint that is \
         always rolled back. The classification is the definer's own, against the session's \
         readable groups (an unreadable id is `not_found`); it returns only ids the caller \
         passed, with an outcome word. The viewer is spent on the stamp.",
    ),
    (
        "claim_visibility.rs",
        "preview_share_with_team_conn",
        "CLASSIFY through 206's definer `epigraph_share_claims_with_team`, as \
         `preview_publicize_conn`: never acting, always rolled back, the definer's own \
         classification of the ids the caller passed and, on request (456), of their saved \
         revisions private to the caller's own home group.",
    ),
    (
        "claim_visibility.rs",
        "preview_conn",
        "The private body of `preview_publicize_conn` and `preview_share_with_team_conn` \
         (above): the same definer call on the same STAMPED transaction, in chunks of 499 ids \
         plus the sentinel, each under its own always-rolled-back savepoint.",
    ),
    (
        "claim_visibility.rs",
        "claims_not_writable_on_session",
        "READ, on the widening act's own caller-STAMPED transaction, of which of the ids the act \
         just moved the SESSION cannot write: row security on the stamped connection is the \
         read filter and `epigraph_writable_groups()` the write test, so the question is what \
         the stamp may do, not what a viewer may see. Returns only ids the caller passed; its \
         one caller (`epigraph_engine::visibility_act`) refuses the act on any id it returns.",
    ),
    (
        "claim_visibility.rs",
        "private_claims_not_writable_on_session",
        "READ, on the caller-STAMPED transaction that files an analysis, of which of the claims \
         it concludes on are private to a group the SESSION does not write: row security on the \
         stamped connection is the read filter and `epigraph_writable_groups()` the write test. \
         Returns only ids the caller passed, each already read through its viewer; its one caller \
         (`routes/crud.rs::create_analysis`) refuses on any id it returns.",
    ),
    (
        "security_event.rs",
        "workflow_caller_write",
        "WRITE of one `security_events` row: the provenance of a non-admin hierarchical-workflow \
         write (who acted, for which human, under which arm), on the write's own system-stamped \
         transaction, attributed to the session principal as 077's `security_events_append` \
         requires. There is no read to filter; the row records a write the caller just made.",
    ),
    (
        "security_event.rs",
        "admin_audit_write",
        "WRITE through migration 112's SECURITY DEFINER `epigraph_admin_audit_write` (batch \
         H-b review): one `security_events` row for an admin workflow write, after re-checking \
         the token's `oauth_clients` grant. There is no read to filter; the row is the audit \
         of a write the caller just made on the same transaction.",
    ),
    (
        "security_event.rs",
        "record_admin_borrow",
        "WRITE through migration 439's SECURITY DEFINER `epigraph_record_admin_borrow`: one \
         `security_events` row and one `admin_borrow_acts` record for a `claims:admin` borrow, \
         after the definer re-checks the token's `oauth_clients` grant and that the session \
         principal is the registered MCP server agent. There is no read to filter; the record \
         admits only the act the same borrowed transaction then makes.",
    ),
    (
        "security_event.rs",
        "audit_admin_borrowed_unmark",
        "WRITE of one `security_events` row on the MAINTENANCE transaction an un-mark commits \
         on: the audit of the `claims:admin` borrow its gate rested on. The `system_agents` and \
         `oauth_clients` reads only decide whether the row is written (registration and grant); \
         the caller learns that one bit. 439's restrictive policy refuses an application \
         session.",
    ),
    (
        "security_event.rs",
        "rejected_link_restated",
        "WRITE of one `security_events` row, attributed to the session principal as 077's \
         `security_events_append` requires: the links a plan wrote where a reviewer had rejected \
         the same one, on the ingest's own transaction. There is no read to filter; the links \
         are the ones that transaction just wrote.",
    ),
    (
        "person_team_group.rs",
        "accept_conn",
        "WRITE through migration 263's principal-bound app-callable definer \
         `epigraph_accept_group_invitation` on the invitee's STAMPED connection: the definer \
         reads the caller from the stamp, finds the invitation only when it names that caller \
         (anyone else is told it does not exist), and answers only the new membership's id, \
         its group and role; the viewer is spent on the stamp.",
    ),
    (
        "person_team_group.rs",
        "create_conn",
        "WRITE through migration 263's principal-bound app-callable definer \
         `epigraph_person_create_team_group` on the creator's STAMPED connection: the creator \
         and admin are read from the stamp, never an argument, and only the new group's id is \
         answered; the viewer is spent on the stamp.",
    ),
    (
        "person_team_group.rs",
        "decline_conn",
        "WRITE through migration 263's principal-bound app-callable definer \
         `epigraph_decline_group_invitation` on the invitee's STAMPED connection: it acts only \
         on an invitation that names the stamped caller (anyone else is told it does not \
         exist) and answers only its group id; the viewer is spent on the stamp.",
    ),
    (
        "person_team_group.rs",
        "invite_conn",
        "WRITE through migration 263's principal-bound app-callable definer \
         `epigraph_invite_to_team_group` on the inviter's STAMPED connection: the definer \
         admits only a live admin of the named group (a non-member is told it does not exist), \
         writes a pending invitation and no membership, and answers only the invitation's id; \
         the viewer is spent on the stamp.",
    ),
    (
        "person_team_group.rs",
        "my_groups_conn",
        "READ through migration 263's principal-bound app-callable definer \
         `epigraph_my_groups` on the caller's STAMPED connection: only the stamped principal's \
         own live memberships (`epigraph_live_memberships` of the stamp, no caller-supplied id) \
         with each group's name, kind and status; the viewer is spent on the stamp.",
    ),
    (
        "person_team_group.rs",
        "my_invitations_conn",
        "READ through migration 263's principal-bound app-callable definer \
         `epigraph_my_group_invitations` on the caller's STAMPED connection: only the pending \
         invitations that name the stamped principal (no caller-supplied id), with each group's \
         name; the viewer is spent on the stamp.",
    ),
    (
        "perspective.rs",
        "set_source_reliability_conn",
        "WRITE of one caller-named `perspectives` row's `properties.source_reliability` on the \
         caller's STAMPED connection (batch H-b review). There is no read to filter: \
         `perspectives`' own row security decides the UPDATE with the stamp's write authority, \
         and the MCP caller has already read the row through its viewer on the same \
         transaction; the returned count lets it refuse a write that changed nothing.",
    ),
    (
        "policy.rs",
        "lock_challenge_create",
        "Takes the transaction-scoped advisory lock `pg_advisory_xact_lock(hashtext(..), \
         hashtext(content))` that serializes concurrent `create_challenge` calls (moved verbatim \
         from `routes/policies.rs`). It reads and writes no table, so there is nothing for a \
         viewer to filter; the caller's STAMPED transaction carries the identity.",
    ),
    (
        "policy.rs",
        "find_challenge_by_hash",
        "READ of the oldest `claims` id labelled `policy:challenge` for a (content_hash, \
         agent_id) pair, moved verbatim from `create_challenge`, on the caller's STAMPED write \
         transaction. It is an idempotency probe for a challenge the SYSTEM agent authors \
         instance-wide and it answers an id only; the stamp's row security decides visibility, \
         exactly as when the statement ran inline in the handler.",
    ),
    (
        "policy.rs",
        "insert_challenge",
        "WRITE (INSERT) of one pending `policy:challenge` claim authored by the SYSTEM agent \
         with a tenancy declaration the handler resolved (`default_decl_for_author_pool`), moved \
         verbatim from `create_challenge` onto the caller's STAMPED write transaction, where \
         migration 122's claims trigger binds the caller. An INSERT has no read to filter, and \
         the write-gate lint watches UPDATE/DELETE only.",
    ),
    (
        "workflow.rs",
        "ingest_anchors",
        "READ of `workflows` only: `find_root_by_canonical` / `head_by_canonical` / \
         `resolve_ingest_parent` lookups by `canonical_name` (batch H-b review, H3's \
         lineage-takeover fix), to decide which existing rows need the caller's authority. \
         Since migration 183 (ruling R-74) `workflows` carries its plan's tenancy and row \
         security, so the stamp of the connection it runs on bounds what it sees: the ingest \
         entry points call it on the plan walk's own transaction, stamped from the CALLER \
         (workflow writes are made as the caller), after migration 202's \
         `name_has_hidden_rows_conn` refused a name with rows that stamp cannot read; a caller \
         viewer predicate could only hide an anchor and so skip an authority check.",
    ),
    (
        "workflow.rs",
        "name_has_hidden_rows_conn",
        "READ of NO table directly: one boolean from migration 202's maintenance-owned \
         definer, whether some `workflows` row of a name fails 183's read policy for the \
         SESSION (its stamp's groups). The question is exactly what the caller's own view \
         cannot answer (row security hides the rows asked about), so a viewer predicate is \
         meaningless here; no row, id or count reaches a caller, and a true answer refuses \
         the write.",
    ),
    (
        "workflow.rs",
        "plan_is_public",
        "READ of `workflows` and `claims`, one boolean (backlog c276b834): whether the row \
         with this id is `visibility = 'public'` in either table, which decides whether a \
         reporter's outcome companion may carry a `workflow:<id>` label. The predicate asks \
         only about PUBLIC rows, which every viewer reads, so a spliced viewer predicate \
         could change nothing; it runs on the reporter's stamped write transaction, whose row \
         security still applies, and answers no row, id or content.",
    ),
    (
        "workflow.rs",
        "resolve_ingest_parent",
        "READ of `workflows` only (U032): the row an ingest links as `parent_id`, the named \
         parent at `generation - 1` or the lineage's predecessor. Since migration 183 (ruling \
         R-74) `workflows` carries its plan's tenancy and row security, so the stamp of the \
         connection it runs on bounds what it sees: the executor and `ingest_anchors` both call \
         it on the plan walk's caller-stamped transaction, so the row authority-checked is the \
         row linked.",
    ),
    (
        "workflow.rs",
        "workflows_executing_step_lineage",
        "AUTHORITY READ of `edges` (`executes`) and `claims` (the parent's `step_lineage_id` \
         siblings), for the `evolve_step` gate; the workflow ids come from the edges, with no \
         join to `workflows`, whose row security (migration 183) would drop a row the caller \
         cannot read. It returns the workflows the caller must hold workflow authority over, so a \
         spliced viewer predicate could only DROP workflows from that set, which makes the gate \
         fail open, never safer. Both callers run it on the caller's own stamped write \
         transaction (MCP `begin_author_stamped_tx`, REST `begin_claim_write`), before the act \
         it gates, so row security on that connection still applies. What it cannot see (since \
         migration 219 a group plan's `executes` edge onto a public step) the gates read through \
         `step_lineage_executors`. Returns workflow ids only, never content.",
    ),
    (
        "edge.rs",
        "lock_executes_target",
        "WRITE-PATH LOCK (backlog bf2e9aa6), private to the edge writers: before an `executes` \
         edge onto a claim is inserted, `WorkflowRepository::lock_step_lineage_shared` on the \
         writer's own transaction. Reads nothing back and returns nothing.",
    ),
    (
        "edge.rs",
        "lock_claims_of_links_conn",
        "WRITE-PATH LOCK (backlog wave e9), crate-private to the mark, its un-mark and the \
         supersession cascade: `FOR KEY SHARE` on the claims at the ends of the links about to \
         move, before the first link row. It returns nothing.",
    ),
    (
        "edge.rs",
        "lock_links_between_claims_conn",
        "WRITE-PATH LOCK, crate-private to the moves of a supersession, a merge and a \
         consolidation: `FOR UPDATE` on the links in force between the retired claims and other \
         claims, in id order, after the claims. It returns nothing.",
    ),
    (
        "edge.rs",
        "lock_claims_of_links_around_conn",
        "WRITE-PATH LOCK (backlog wave e9): the locks of `lock_claims_of_retirement_conn` and \
         `lock_claims_of_unmark_conn`, in one id order. It returns nothing.",
    ),
    (
        "edge.rs",
        "lock_claims_of_links_around_once_conn",
        "WRITE-PATH LOCK (backlog wave e9): one round of `lock_claims_of_links_around_conn`. It \
         returns nothing.",
    ),
    (
        "edge.rs",
        "ends_of_links_conn",
        "WRITE-PATH LOCK (backlog wave e9), private to `lock_claims_of_links_around_conn`: the \
         ids at the ends of the links about to move, to see whether a round of its locks missed \
         one. They are compared and dropped.",
    ),
    (
        "edge.rs",
        "lock_claims_of_links_between_conn",
        "WRITE-PATH LOCK (backlog wave e9): the `FOR KEY SHARE` statement of \
         `lock_claims_of_links_conn` and `lock_claims_of_links_around_conn`. It returns nothing.",
    ),
    (
        "edge.rs",
        "lock_claims_of_unmark_conn",
        "WRITE-PATH LOCK (backlog wave e9), crate-private to the un-mark and the move of a \
         supersession: the duplicate's (superseded claim's) row `FOR UPDATE` and the chain of its \
         canonical (replacement) `FOR SHARE`, each at its place among the claims \
         of `lock_claims_of_links_conn`, in one id order. It returns nothing.",
    ),
    (
        "edge.rs",
        "lock_claims_of_retirement_conn",
        "WRITE-PATH LOCK (backlog wave e9), crate-private to the acts that retire claims: \
         the row of each retired claim `FOR UPDATE` at its place among the claims of \
         `lock_claims_of_links_conn`, in one id order. It returns nothing.",
    ),
    (
        "edge.rs",
        "lock_plans_of_links_conn",
        "WRITE-PATH LOCK (backlog wave e9), crate-private to the re-pointing writers: `FOR KEY \
         SHARE` on the workflows at the ends of the links about to move, before the first claim \
         row. It returns nothing.",
    ),
    (
        "edge.rs",
        "lock_link_endpoints",
        "WRITE-PATH LOCK (backlog 54ae8f50), crate-private to the create-or-get claim links and \
         the edge import: the shared half of the per-claim advisory link lock on both \
         endpoints, on the writer's own transaction. Names no table, reads nothing back and returns nothing.",
    ),
    (
        "edge.rs",
        "lock_link_endpoints_shared",
        "WRITE-PATH LOCK (backlogs 54ae8f50, d24e7189): the shared half of the per-claim advisory \
         link lock on each named claim, in id order, on the writer's own transaction. Names no \
         table, reads nothing back and returns nothing.",
    ),
    (
        "edge.rs",
        "lock_link_fact",
        "WRITE-PATH LOCK, private to the create-or-get claim links: the exclusive advisory lock \
         on one link's own key (its ends and its relationship), on the writer's own transaction, \
         before the INSERT of a link the probe did not find. Names no table, reads nothing back \
         and returns nothing.",
    ),
    (
        "edge.rs",
        "lock_symmetric_link",
        "WRITE-PATH LOCK, private to the create-or-gets of a symmetric claim link: both ends' \
         link locks, and `lock_link_fact` when the pair has no such link in force that the \
         session's own row security shows it. Returns nothing.",
    ),
    (
        "edge.rs",
        "lock_link_facts",
        "WRITE-PATH LOCK: `lock_link_fact` on each link a batch writer names, in one order for \
         every writer, on the writer's own transaction. Names no table, reads nothing back and \
         returns nothing.",
    ),
    (
        "edge.rs",
        "lock_missing_link_facts",
        "WRITE-PATH LOCK: `lock_link_fact` on those links a document ingest names that no row \
         states yet, by the probe of the create that follows, on the ingest's own transaction. \
         The probe decides only which locks are taken; nothing is returned.",
    ),
    (
        "edge.rs",
        "try_lock_link_endpoint",
        "WRITE-PATH LOCK, crate-private to the supersession cascade: the per-claim advisory link \
         lock of one claim if it is free, on the cascade's own privileged transaction. Names no \
         table; it returns whether it was taken.",
    ),
    (
        "edge.rs",
        "lock_link_endpoint_for_repoint",
        "WRITE-PATH LOCK (backlog 54ae8f50), crate-private to the supersession cascade and the \
         commit of a candidate claim: the \
         exclusive half of the per-claim advisory link lock on the claim it re-points edges onto, \
         on the cascade's own privileged transaction. Names no table, reads nothing back and \
         returns nothing.",
    ),
    (
        "claim.rs",
        "lock_repoint_destination",
        "WRITE-PATH LOCK (backlog 449a2afb), private to the replacement cascades (supersede, \
         dedup repair, merge, un-mark reversal): before they re-point edges onto a claim, \
         `FOR KEY SHARE` on that destination's row and then \
         `WorkflowRepository::lock_step_lineage_shared` on it (an evolve's row-then-key order), \
         on the cascade's own privileged transaction, so a re-pointed `executes` edge serializes \
         against an `evolve_step` of the destination's lineage. Reads nothing back and returns \
         nothing.",
    ),
    (
        "workflow.rs",
        "lock_for_plan_edit",
        "WRITE-PATH LOCK, not a disclosure. Moved here from EXECUTOR_WITHOUT_VIEWER when it became \
         two statements on one connection: 237's definer locks the one `workflows` row \
         `add_step`, `delete_step` or `evolve_step` is about to edit (`FOR UPDATE`), then an \
         advisory lock is taken on the id the caller passed. Row security on the act's stamped \
         connection bounds the row it can lock; the boolean says whether it did and reaches no \
         response; the caller's authority is the workflow gate over the same id.",
    ),
    (
        "workflow.rs",
        "lock_plans_for_evolve",
        "WRITE-PATH LOCK, not a disclosure: `lock_for_plan_edit`, id by id, on the plans whose \
         step an `evolve_step` is about to replace, on the caller-stamped write transaction. The \
         ids come from the act's own authority passes, and it returns nothing. Row security on \
         that connection bounds the rows it can lock; the advisory lock beside each row is keyed \
         on the id alone and tells the caller nothing.",
    ),
    (
        "workflow.rs",
        "lock_step_lineage_for_evolve",
        "WRITE-PATH LOCK (backlog bf2e9aa6), not a disclosure: the evolve's own `FOR UPDATE` of \
         the parent it is about to evolve, on the caller-stamped write transaction (the same row \
         lock `ClaimRepository::evolve_step_conn` takes), then the lineage's advisory lock. It \
         returns only whether the row was found; the lineage key never leaves the function. \
         Row security on that connection still bounds the row it can lock.",
    ),
    (
        "workflow.rs",
        "lock_step_lineage_shared",
        "WRITE-PATH LOCK (backlog bf2e9aa6), not a disclosure: an `executes` writer's share-mode \
         advisory lock on the target claim's step lineage, taken on the writer's own \
         transaction before its INSERT. It reads the target's `step_lineage_id` only to key the \
         lock, under that connection's row security, re-reading it after each grant until the \
         key settles (a concurrent back-fill re-keys the lineage), and returns nothing; a target \
         the session cannot read is refused as not found, exactly as a missing one.",
    ),
    (
        "workflow.rs",
        "step_lineage_executors",
        "AUTHORITY READ through migration 219's definer \
         `epigraph_step_lineage_executors(claim)`: every workflow that executes the claim's step \
         lineage, read UNFILTERED (the edges and lineage members, no join to `workflows`), for \
         the `evolve_step` gates, which must hold workflow authority over each one. A spliced \
         viewer predicate could only DROP workflows from the set, which makes the gate fail \
         open. The ids stay in the server: a gate answers every refusal over an id the caller's \
         own read did not return as a missing parent. Returns workflow ids only, never content.",
    ),
    (
        "workflow.rs",
        "bound_statements",
        "NO TABLE: reads and sets the transaction's `statement_timeout` (migration 544's evolve \
         limit), and touches no graph row.",
    ),
    (
        "workflow.rs",
        "lock_lineages_for_audience_change",
        "LOCK of `workflows` rows, nothing returned (migration 545): the same rows as \
         `lock_lineages_for_deprecation`, for a share and a take-back, through 545's SECURITY \
         DEFINER `epigraph_lock_workflows_for_audience_change`, which restates 183's read \
         predicate for the session.",
    ),
    (
        "workflow.rs",
        "lock_rows_for_audience_change",
        "LOCK of `workflows` rows, nothing returned: the call of 545's \
         `epigraph_lock_workflows_for_audience_change`, on the ids \
         `lock_lineages_for_audience_change` or `lock_public_plans_of_claims_conn` read.",
    ),
    (
        "workflow.rs",
        "rows_of_lineages",
        "READ of `workflows` ids for a lock, never returned to a caller of the crate: every \
         generation of the named plans that the session's row security lets it read, for \
         `lock_lineages_for_deprecation`, `lock_lineages_for_audience_change` and \
         `ClaimRepository::note_links_before_take_back_conn`.",
    ),
    (
        "workflow.rs",
        "lock_lineages_for_deprecation",
        "LOCK of `workflows` rows, nothing returned. Moved here from EXECUTOR_WITHOUT_VIEWER by \
         migration 237 (workflows UPDATE owner scope): a row lock is checked against the UPDATE \
         policy, which since 237 admits only a writer of the row's owner group, so the old \
         `SELECT ... FOR UPDATE` on the stamp would lock only the caller's own-group rows of a \
         public lineage and let two deprecations write-skew. It now issues N+1 statements on ONE \
         connection, which a generic executor cannot express: the rows sharing a \
         `canonical_name` with the targets are read on the CALLER's stamped transaction \
         (183's `workflows_read` row security bounds them, no lock), then each is locked in id \
         order through 237's SECURITY DEFINER `epigraph_workflow_lock_readable`, which restates \
         183's read predicate for the session. The caller's authority is \
         `require_workflow_authority`; no row, id or count reaches the caller.",
    ),
    (
        "workflow.rs",
        "admin_deprecate_row",
        "WRITE through migration 237's SECURITY DEFINER `epigraph_admin_deprecate_workflow_row` \
         (re-bodied by 364). No request path calls it since operator ruling 99bf36ee (a \
         retirement has no admin arm); the binding serves the definer's own tests (the \
         `admin_patch_claim_conn` shape). The function takes the admin from the session's \
         `epigraph.principal_id`, re-checks the token's live `claims:admin` grant in \
         `oauth_clients` through `client_id`, and writes `workflows.retired_at` (now, where it \
         is NULL; nothing else) plus its `workflows.admin_write` \
         `security_events` audit row on the caller's transaction; it returns a changed-row \
         count. There is no read to filter.",
    ),
    (
        "workflow.rs",
        "retire_plan_members",
        "WRITE through the SECURITY DEFINER `epigraph_retire_plan_members` (364, re-bodied by \
         435), for `delete_step`: `valid_to = now()` on the `executes` edges named, each an \
         in-force membership edge of the one workflow (WFO06 otherwise), admitted only for a \
         privileged session or a live ADMIN of the `workflows` row's owner group on a stamp \
         that writes it (WFO05, 42501). The edge ids were read on the caller's own stamped transaction (row \
         security bounds that read), so it names no edge the caller cannot see; it returns a \
         count, and there is no read for a viewer to filter.",
    ),
    (
        "workflow.rs",
        "plan_step_skeleton",
        "ORDER READ through migration 259's definer `epigraph_plan_step_skeleton(workflow, \
         visible)`: the plan's `executes` edges and `step_follows` pairs read UNFILTERED, with \
         every claim not in `visible` masked to a per-result token, so `plan_step_claim_ids` \
         can order the whole plan and list the caller's steps only up to the first one it \
         cannot read (backlog a1474e22). A spliced viewer predicate would hide exactly the \
         steps whose absence shifts the caller's slots. Its only caller passes the step ids it \
         read under the viewer's own predicates as `visible`; no hidden claim id is returned.",
    ),
    (
        "agent_lookup.rs",
        "author_nodes",
        "READ of `agents` (id, agent_type, public_key; display_name only where migration 309's \
         `epigraph_agent_disclosure` admits the STAMPED ingest session) by id for the document \
         ingest's explicit-author check, plus migration 148's `system_agents` registry (no row \
         security). No tenancy columns; the name's audience is the session, not a viewer bind.",
    ),
    (
        "agent_lookup.rs",
        "disclosed_roles",
        "READ through migration 198's `epigraph_disclosed_role_assignments` SECURITY DEFINER \
         function, the agent-lookup card's only reader of `role_assignments` (FORCE RLS, holder \
         only). The function decides in its body, on the SESSION: non-elevating roles for any \
         agent (a subset of 123's public projection), any role of the session principal itself, \
         everything on a privileged session. No tenancy columns; nothing for a Viewer to add.",
    ),
    (
        "agent_lookup.rs",
        "disclosed_attachments",
        "READ through migration 269's `epigraph_disclosed_role_attachments` SECURITY DEFINER \
         function, the agent-lookup card's only reader of `role_agents` (FORCE RLS, privileged \
         or definer only). The function decides in its body, on the SESSION: the attachments of \
         the session principal itself, of an agent whose human is the session principal, \
         everything on a privileged session, and nothing for anyone else. No tenancy columns; \
         nothing for a Viewer to add.",
    ),
    (
        "agent_lookup.rs",
        "exact_name_candidates",
        "READ of `agents` (id, display_name, created_at, agent_type, public_key) by folded-name \
         equality, excluding migration 148's `system_agents` rows: the document ingest's \
         same-name author candidates. A match the STAMPED ingest session may not name (migration \
         309's `epigraph_human_named_to_viewer`) is dropped before it is ranked or counted; no \
         tenancy columns, and the audience is the session, so there is no Viewer to add.",
    ),
    (
        "agent_lookup.rs",
        "match_by_name",
        "delegates to `match_ranked` (below): the name matcher over `agents`, which has no \
         tenancy columns; whether a candidate's name or ORCID / ROR may match is decided by \
         migration 309's `epigraph_agent_disclosure` on the STAMPED session the caller passes.",
    ),
    (
        "agent_lookup.rs",
        "match_ranked",
        "READ of `agents` by folded name / ORCID / ROR: untenanted (077 `agents_identity` USING \
         (true)); each raw match is kept only on a tier migration 309's `epigraph_agent_disclosure` \
         admits on the STAMPED session (`named` for the name tiers, `details` for ORCID / ROR), \
         before the LIMIT. The audience is the session; a viewer bind would be a second source.",
    ),
    (
        "supersede_delta.rs",
        "retired_source_edge_bbas",
        "READ of `mass_functions` joined to `edges` and `claims`: the live edge-keyed BBAs a retired claim's edges froze onto current claims (K10). Shared by the supersede cascade, the retroactive sweep and the dry-run delta, which all run it on the privileged maintenance connection: a scoped viewer would make the cascade leave other groups' stale BBAs in place and the delta under-count.",
    ),
    (
        "supersede_delta.rs",
        "moved_support",
        "READ of `mass_functions` joined to `edges` and `claims`: the live BBAs a supersession left on the claim it retired, keyed on edges that now target another claim, and the successor's own unwired copies of links that stayed. Read by the supersede cascade alone, on the privileged maintenance connection: a scoped viewer would make it leave other groups' support uncounted on the successor. Ids and the relationship; nothing of the supporters' content or belief.",
    ),
    (
        "supersede_delta.rs",
        "reached_from",
        "READ of `edges`: which of the given claims the given claims lead to, so that the supersede cascade does not feed a retired claim's own evidence back to its successor. Read by that cascade alone, on the privileged maintenance connection: a scoped viewer would miss a loop through another group's claim. Ids and one boolean.",
    ),
    (
        "supersede_delta.rs",
        "supersedes_edge_bbas",
        "READ of `mass_functions` joined to `edges` and `claims`: the live BBAs keyed on a `supersedes` edge (K12(b)), measured, never removed, by the supersede belief fixes' dry-run delta (supersede SPEC §11 K0), moved out of epigraph-engine's supersede_delta by backlog c6a964f8. It runs on the privileged maintenance connection; a scoped viewer would under-count.",
    ),
    (
        "supersede_delta.rs",
        "r131_factorless_edges",
        "READ of `edges`, `claims` and `factors`: the in-force corroborates / refutes edges between current claims that carry no BP factor (ruling R-131), for the supersede belief fixes' dry-run delta (supersede SPEC §11 K0), moved out of epigraph-engine's supersede_delta by backlog c6a964f8 and the operator's r131 factor mint. Maintenance connection; the mint must see every group's edges.",
    ),
    (
        "supersede_delta.rs",
        "retired_source_retracted_bba_count",
        "READ of `mass_functions`, one count: the retracted edge-keyed BBAs a K10 invalidation keeps (retracted_key_kept), for the supersede belief fixes' dry-run delta (supersede SPEC §11 K0), moved out of epigraph-engine's supersede_delta by backlog c6a964f8. One scalar leaves the function, on the privileged maintenance connection.",
    ),
    (
        "supersede_delta.rs",
        "set_local_statement_timeout",
        "No table: `SET LOCAL statement_timeout` inside the dry-run delta's own REPEATABLE READ READ ONLY transaction, for the supersede belief fixes' dry-run delta (supersede SPEC §11 K0), moved out of epigraph-engine's supersede_delta by backlog c6a964f8. It reads and returns no row, so there is nothing a viewer could filter.",
    ),
    (
        "supersede_delta.rs",
        "transaction_mode",
        "No table: `current_setting('transaction_read_only')` and `current_setting('transaction_isolation')`, read back so a delta report proves the transaction it ran in, for the supersede belief fixes' dry-run delta (supersede SPEC §11 K0), moved out of epigraph-engine's supersede_delta by backlog c6a964f8. Returns two settings, never a row.",
    ),
    (
        "supersede_delta.rs",
        "edge_relationship_spellings",
        "READ of `edges` by id: the stored relationship spelling of edges the delta already selected through `supersedes_edge_bbas` on the same maintenance connection, for the supersede belief fixes' dry-run delta (supersede SPEC §11 K0), moved out of epigraph-engine's supersede_delta by backlog c6a964f8. Returns `(id, relationship)` of ids the caller holds.",
    ),
    (
        "supersede_delta.rs",
        "claim_cache_rows",
        "READ of `claims` by id: the raw cache columns (belief, plausibility, pignistic_prob, classification) of the claims holding rows the delta selected, so it can report old beside new, for the supersede belief fixes' dry-run delta (supersede SPEC §11 K0), moved out of epigraph-engine's supersede_delta by backlog c6a964f8. Maintenance connection; the ids are the caller's own selection.",
    ),
    (
        "system_agent.rs",
        "lookup",
        "READ of migration 148's `system_agents` row for one role, with \
         `epigraph_operator_binding_armed()`: an AUTHORITY record mapping a system role to an \
         agent, not a corpus row. It has no `visibility` / `owner_group_id` and no row security \
         by design, and the workflow-ingest resolvers read it on the system-agent-stamped \
         connection, so there is nothing for a viewer to filter.",
    ),
    (
        "system_agent.rs",
        "registered_agent_ids",
        "READ of every `system_agents.agent_id` (migration 148; one row per system role): the \
         author-name loops' check that a document never adopts a registered system agent as its \
         author. An authority record with no tenancy columns and no row security; nothing for \
         a viewer to filter.",
    ),
    (
        "mass_function.rs",
        "refuse_own_words_on_sealed_claim",
        "WRITE path: the claim of the ONE BBA the caller is about to retract or restore, and \
         whether it is sealed, on the act's own transaction. A row this session cannot read \
         yields no answer here, and the act then answers it as missing. It projects no row \
         content.",
    ),
    (
        "mass_function.rs",
        "retract_conn",
        "WRITE through migration 184's SECURITY DEFINER `epigraph_retract_mass_function` \
         (ruling R-79). The function takes the retractor from the session's \
         `epigraph.principal_id` and applies the read control itself, from the same session \
         GUCs a Viewer is stamped from: a row that is neither public nor in \
         `epigraph_session_groups()` is 'mass function not found', the answer a random id gets. \
         It writes the three retract columns of one row and one `security_events` audit row; no \
         FROM is left for a viewer splice. Pinned by `bba_retract.rs`.",
    ),
    (
        "mass_function.rs",
        "unretract_conn",
        "WRITE through migration 184's SECURITY DEFINER `epigraph_unretract_mass_function` \
         (ruling R-103), the twin of `retract_conn`: the same principal, the same read control \
         from the session GUCs (an unreadable row is 'mass function not found', like a random \
         id), the same authority. It clears the three retract columns of one row and writes one \
         `security_events` audit row; no FROM is left for a viewer splice. Pinned by \
         `bba_retract.rs`.",
    ),
    (
        "claim_signature_revocation.rs",
        "revoke_conn",
        "WRITE through migration 498's SECURITY DEFINER `epigraph_revoke_claim_signature` \
         (backlog 02962931). The function takes the revoker from the session's \
         `epigraph.principal_id`, re-checks the token's `oauth_clients` grant and applies the \
         read control itself, from the same session GUCs a Viewer is stamped from: a claim that \
         is neither public nor in `epigraph_session_groups()` is `not_found`, the answer a \
         random id gets. No FROM is left for a viewer splice. Pinned by \
         `revoke_signature_app_role.rs`.",
    ),
    (
        "claim.rs",
        "admin_patch_claim_conn",
        "WRITE through migration 111's SECURITY DEFINER `epigraph_admin_patch_claim` (batch H-b, \
         D2). The function takes the admin from the session's `epigraph.principal_id`, re-checks \
         the token's `oauth_clients` grant and writes one `claims` row plus its `security_events` \
         audit row; there is no read to filter, and the target is one caller-named claim the \
         caller has already read through its own viewer.",
    ),
    (
        "instance_admin.rs",
        "privatization_authority",
        "READ of `groups` and of `group_memberships` through migration 273's \
         `epigraph_group_live_roster` (live admins only, backlog a91d957d), returning four scalars \
         and no ids. It MUST run on the maintenance connection and its own doc says why: a count \
         of a target group's other live admins narrowed to what the CALLER can see would report \
         zero for a caller who cannot see the roster, and refuse — a fail-closed wrong answer that is \
         indistinguishable from the true one. A viewer predicate here would corrupt the \
         authorisation decision rather than protect it.",
    ),
    (
        "oauth_client.rs",
        "set_agent_id",
        "WRITE of one column, write-once. `oauth_clients` has no tenancy at all — neither \
         `visibility` nor `owner_group_id` — the same absent-column argument as `get_by_id_conn` \
         above. The `AND agent_id IS NULL` guard is the control that matters here: it makes the \
         link unrebindable, so a re-mint or a raced first-mint can never transfer the ownership \
         and membership decisions made under the old identity.",
    ),
    (
        "oauth_client.rs",
        "lock_by_id_conn",
        "READ, `FOR UPDATE`, of one `oauth_clients` row: the table has no tenancy at all, the \
         same absent-column argument as `get_by_id_conn` above. Its callers are \
         `epigraph-operator`'s client verbs (`grant-client-scope`, `grant-authority-scope`, \
         `approve-client` and their siblings), which run on the maintenance DSN alone and refuse \
         a login outside `epigraph_maintenance`; the row lock is what makes the change each \
         computes a compare-and-swap.",
    ),
    (
        "oauth_client.rs",
        "set_scopes_conn",
        "WRITE of `allowed_scopes` and `granted_scopes` on one `oauth_clients` row, a table with \
         no tenancy (see `get_by_id_conn`). The authority is the caller's, not a row predicate: \
         `epigraph-operator`'s scope commands reach it only on the maintenance DSN, for one \
         scope at a time (`grant-client-scope`: an admin-only scope on a HUMAN client; \
         `grant-authority-scope`: `groups:authority` on a service or human client), and write \
         their `security_events` row on the same transaction.",
    ),
    (
        "oauth_client.rs",
        "lock_by_client_name_conn",
        "READ, `FOR UPDATE`, of the `oauth_clients` rows stored under one name: a table with no \
         tenancy (see `get_by_id_conn`). Its one caller is `bootstrap_clients`, an operator-run \
         binary, which must see EVERY row under a canonical name to refuse an ambiguous one; a \
         filter would hide the row it exists to find.",
    ),
    (
        "oauth_client.rs",
        "reconcile_scopes_by_id_conn",
        "WRITE of `allowed_scopes` and `granted_scopes` on one `oauth_clients` row by primary \
         key, a table with no tenancy (see `get_by_id_conn`). Its one caller is \
         `bootstrap_clients`, on the row `lock_by_client_name_conn` resolved in the same \
         transaction, and the scopes are the release's own `scopes_for(name)`.",
    ),
    (
        "oauth_client.rs",
        "create_conn",
        "WRITE of one `oauth_clients` row, a table with no tenancy (see `get_by_id_conn`). It is \
         `create`'s body on the caller's connection, so `bootstrap_clients` can store its three \
         clients in one transaction; what may be registered is decided by the caller.",
    ),
    (
        "privatization.rs",
        "create_previewed_plan",
        "WRITE of one `privatization_plans` row in the `previewed` state. `privatization_plans` \
         has NO tenancy column at all — no `visibility`, no `owner_group_id` — the same argument \
         `load_plan_conn` above makes for reads of it. Migration 087's policies plus the guard \
         that `RAISE`s (which the route maps to 403) are the control on who may create one.",
    ),
    (
        "privatization.rs",
        "freeze_into",
        "WRITE into `privatization_plan_items`, whose `INSERT ... SELECT` joins `claims` to record \
         each item's prior state. It belongs to the SELECTION pass, which this module's own docs \
         require to run UNFILTERED under a bypass viewer: a selection narrowed to what the actor \
         can see would silently omit exactly the rows privatization exists to catch and then \
         report success. Nothing crosses to the caller — the return value is the row COUNT, and \
         ids and content are re-filtered under the actor's own viewer by `visible_previews`.",
    ),
    // ── Unit E (R3 release gate). The `_conn` siblings the ingest executor and
    // the DS/consolidate conversions needed so their writes can ride ONE stamped
    // transaction. Each is the pool-taking original's body, moved; the pool form
    // now delegates. Every one is a WRITE whose control is the connection's
    // stamped GUCs evaluated by the table's `WITH CHECK`, the argument
    // `update_labels_conn` states — except the three group_membership.rs READS
    // at the end, which state their own.
    (
        "agent.rs",
        "create_conn",
        "WRITE. INSERT INTO `agents` plus its best-effort `agent.registered` event. `agents` is \
         not tenant-partitioned (authorship must render on a public claim; migration 077's policy \
         on it admits the provisioning INSERT), so there is no read predicate to splice. The \
         event emit rides `publish_or_log_conn`'s SAVEPOINT, because a swallowed failure inside \
         a caller's transaction would otherwise surface as a silent ROLLBACK at COMMIT.",
    ),
    (
        "agent.rs",
        "create_seed_derived_conn",
        "WRITE. `create_conn`'s INSERT INTO `agents` with `key_kind = 'seed-derived'` (migration \
         230, backlog bfc2eff8) for an agent whose key is derived from a public seed. `agents` is \
         not tenant-partitioned (as `create_conn`), so there is no read predicate to splice; \
         077's `agents_provision` WITH CHECK admits the kind (it refuses only `derived`).",
    ),
    (
        "agent.rs",
        "insert_seed_derived_conn",
        "WRITE. The INSERT of `create_seed_derived_conn`, with the `properties` of the row; the \
         same policy decides it.",
    ),
    (
        "agent.rs",
        "public_identifier_conn",
        "UNTENANTED. The id of the public `agents` row the server stored under, or for, a key \
         nobody can prove: `agents` has no visibility column, and the read asks unscoped rows only. No name \
         leaves it.",
    ),
    (
        "agent.rs",
        "create_public_identifier_conn",
        "WRITE. `create_seed_derived_conn` in a savepoint, again under a fresh key when the first \
         one is held. Reads nothing.",
    ),
    (
        "agent.rs",
        "find_or_create_public_organization_conn",
        "WRITE, with the find around it: an organization's public node by \
         `public_organization_conn`, or `create_public_identifier_conn` under the name lock.",
    ),
    (
        "agent.rs",
        "public_organization_conn",
        "UNTENANTED. An organization's public `agents` row by its keys, unscoped rows only (as \
         `public_identifier_conn`). The name is compared, never returned.",
    ),
    (
        "agent.rs",
        "create_or_get_declaring_conn",
        "WRITE, with the find-by-key around it: the existing `agents` row holding the key, or \
         the INSERT of `create_conn` / `create_seed_derived_conn` in a savepoint. `agents` is \
         not tenant-partitioned (as `create_conn`), so there is no read predicate to splice; its \
         caller (`create_agent`) redacts a found row through the disclosure before serializing.",
    ),
    (
        "agent.rs",
        "create_group_author_conn",
        "WRITE. INSERT INTO `agents` of a group author node (migration 405, backlog 34864fb5): \
         its `scope_group_id`, its scoped name key, a fresh non-verifier key. Row security on \
         the stamped connection decides it (405's `agents_scoped_row_writable` admits only a \
         group the session writes); its fallback re-read is `group_author_id_conn`'s."
    ),
    (
        "agent.rs",
        "find_or_create_group_organization_conn",
        "WRITE. `create_group_author_conn`'s row for an organization (backlog 34864fb5), under \
         the organization's own scoped key: the same INSERT, the same row security.",
    ),
    (
        "agent.rs",
        "insert_group_node_conn",
        "WRITE. The one INSERT behind `create_group_author_conn` and \
         `find_or_create_group_organization_conn`, decided by 405's \
         `agents_scoped_row_writable` on the stamped connection.",
    ),
    (
        "agent.rs",
        "group_author_id_conn",
        "READ of one group's author node for a name (migration 405), by scope group and scoped \
         name key. Filtered by 405's `agents_identity` on the stamped connection (a group the \
         session reads), which is the viewer's filter: the walk asks it only for the scope its \
         own ingest declared.",
    ),
    (
        "agent.rs",
        "create_signer_conn",
        "WRITE. `create_conn`'s INSERT INTO `agents` with `agent_type` bound from the closed \
         `SignerAgentType` ('llm' | 'software_agent', backlog 9d4673a0) for a process's own \
         signer. `agents` is not tenant-partitioned (as `create_conn`), so there is no read \
         predicate to splice; `key_kind` keeps its default, which 077's `agents_provision` \
         WITH CHECK admits.",
    ),
    (
        "agent.rs",
        "registered",
        "WRITE. The shared tail of `create_conn`, `create_seed_derived_conn` and \
         `create_signer_conn`: the best-effort \
         `agent.registered` event on the caller's connection (through `publish_or_log_conn`'s \
         SAVEPOINT) and the returned `Agent`. Reads no row.",
    ),
    (
        "claim.rs",
        "consolidate_conn",
        "WRITE. `ClaimRepository::consolidate`'s body, moved so `consolidate_claims` can run it \
         inside a transaction stamped from the acting agent. Its reads (`FOR UPDATE` lock of the \
         sources, the edge-migration candidate scan, the idempotency probe) are VISIBILITY-EXEMPT \
         write-path reads of rows it is about to mutate; `claims_tenancy`'s USING and WITH CHECK \
         on the stamped connection are what authorise them (a private foreign source is \
         invisible to the lock and refuses with NotFound; a public foreign one fails WITH CHECK).",
    ),
    (
        "claim.rs",
        "create_conn",
        "WRITE. `ClaimRepository::create`'s body on a caller's connection, so `ingest_document`'s \
         content-addressed atoms ride the document walk's stamped transaction. Its \
         `content_hash` dedup probe is the existing VISIBILITY-EXEMPT write-path read; the \
         INSERT is authorised by claims_tenancy's WITH CHECK, and the `claim.created` event rides \
         `publish_or_log_conn`'s SAVEPOINT.",
    ),
    (
        "claim.rs",
        "create_conn_serialized",
        "WRITE. `create_conn`'s body, run inside the scope `create_conn` opens so the \
         (content_hash, agent_id) dedup lock outlives its own statement (backlog 00f1a517). Same \
         argument as create_conn: the lock reads no row, the `content_hash` dedup probe is the \
         existing VISIBILITY-EXEMPT write-path read, and the INSERT is authorised by \
         claims_tenancy's WITH CHECK.",
    ),
    (
        "claim.rs",
        "find_by_content_hash_legacy_conn",
        "WRITE-PATH READ. `create_conn`'s legacy `content_hash` dedup probe, moved into one \
         function so the unlocked hit check and the re-check under the (content_hash, agent_id) \
         dedup lock run the same SQL (backlog 00f1a517). It is the existing VISIBILITY-EXEMPT \
         write-path read: its only callers are create_conn and create_conn_serialized, which \
         return the row as the answer to their own create, not a disclosure to a viewer.",
    ),
    (
        "claim.rs",
        "create_signed_legacy_conn",
        "WRITE. The one body of create_signed_reporting_conn and create_signed_converging_conn, which differ only in what a dedup hit on a candidate waiting for review does (backlog d24e7189). Same argument as create_signed_reporting_conn.",
    ),
    (
        "claim.rs",
        "create_signed_converging_conn",
        "WRITE. create_signed_reporting_conn for the document walk, which points at a claim waiting for review instead of refusing (backlog d24e7189): the same probes and INSERT, authorised by claims_tenancy's WITH CHECK on the caller's stamped connection.",
    ),
    (
        "claim.rs",
        "refuse_waiting_claim",
        "WRITE-PATH READ. Whether the row a dedup probe just returned to this caller is a candidate waiting for review (backlog d24e7189): one boolean by the id the caller already holds. The probe that found the id is the filtered or exempt read; this adds no row to it.",
    ),
    (
        "claim.rs",
        "set_properties_conn",
        "WRITE. `UPDATE claims SET properties` by primary key on a claim the same transaction \
         just created — the ingest walk's hierarchy metadata. Authorised by claims_tenancy's \
         WITH CHECK; `rows_affected() == 0` stays an error, which on a stamped connection is \
         what keeps a USING-hidden target from reading as success.",
    ),
    (
        "claim.rs",
        "create_with_id_if_absent_conn",
        "WRITE. `INSERT INTO claims ... ON CONFLICT (id) DO NOTHING` for the ingest paths' \
         deterministic ids, plus the SAVEPOINT-wrapped `claim.created` event. Same argument as \
         `update_labels_conn`: authorised by claims_tenancy's WITH CHECK on the stamped \
         connection, not by a read predicate.",
    ),
    // ── Batch W10 (migration 117): the retraction cascade split into the
    // caller's ACT (on its own stamped transaction; authorised by the table's
    // WITH CHECK against that stamp) and the ADMINISTRATIVE repair (on the
    // privileged maintenance connection, which each refuses to run without).
    // Their reads are existence / lock / verification probes of the rows they
    // are about to mutate; none is a disclosure to a caller.
    (
        "claim.rs",
        "supersede_act_conn",
        "WRITE. The supersession's act on the caller's stamped transaction: ONE conditional \
         `UPDATE claims … WHERE id = $1 AND is_current RETURNING` that retires the old claim \
         (nulling both vectors) and returns what the replacement inherits, then the replacement \
         INSERT, the `supersedes` edge and the actor's `AUTHORED` edge; authorised by \
         claims_tenancy's / edges_tenancy's USING and WITH CHECK. A row lock of the old claim \
         runs first and returns nothing to the caller, then \
         refuse_sealed_predecessor and refuse_uncommitted_claims (their own entries). Its other read runs only when \
         that UPDATE matched no row: `SELECT is_current` of the old claim under the caller's \
         row security, to classify the refusal. No row is NotFound, so a claim the caller \
         cannot read refuses exactly as a missing one; a readable retired claim is the State \
         refusal (already superseded) and a readable current one is WriteRefused, both about \
         a row the caller can already read. It projects one boolean, never row content \
         (supersede_concurrency.rs pins all three).",
    ),
    (
        "claim.rs",
        "refuse_sealed_predecessor",
        "WRITE path: one boolean, under the claim's row lock, on the transaction of the act that \
         is about to supersede it (supersede_act_conn, evolve_step_conn, a merging \
         consolidate_act_conn): is the claim current and sealed. Read under the caller's row security, so it says nothing of a claim or a \
         seal the caller cannot read.",
    ),
    (
        "claim.rs",
        "refuse_sealed_edit_conn",
        "WRITE path: two booleans of ONE claim, on the transaction of the edit of its labels or \
         properties, under its row lock or after an UPDATE that matched nothing: is the claim \
         sealed. Read under the caller's row security, so it says nothing of a claim or a seal \
         the caller cannot read; it projects no row content.",
    ),
    (
        "claim.rs",
        "either_sealed_conn",
        "WRITE path: one boolean about the TWO claims a duplicate mark or a retraction links, on \
         the act's own transaction after it locked the claim it retires: is either sealed. It \
         decides whether the act's record keeps the caller's reason. Read under the caller's row \
         security; it projects no row content.",
    ),
    (
        "claim.rs",
        "claim_is_sealed_conn",
        "WRITE path: `either_sealed_conn` above, asked of one claim: one boolean, on the \
         transaction of a write of evidence or a belief input (`update_with_evidence`, \
         `refuse_unlisted_words_on_sealed_claim`), after it took the claim's lock. Read under \
         the caller's row security; it projects no row content.",
    ),
    (
        "claim.rs",
        "sealed_advice",
        "WRITE path: the read of `refuse_sealed_edit_conn` above, shared with \
         `refuse_restating_sealed_conn`: two booleans of ONE claim the act already holds.",
    ),
    (
        "claim.rs",
        "refuse_restating_sealed_conn",
        "WRITE path: as `refuse_sealed_edit_conn`, for a claim made from the named one \
         (`evolve_step_conn` with `revises`, an abstraction in `consolidate_act_conn`), under \
         the row lock the act took. It projects no row content.",
    ),
    (
        "claim.rs",
        "refuse_challenge_of_unopened_conn",
        "WRITE path: two booleans about ONE claim and the caller's own membership, on the \
         transaction of the caller's challenge of that claim: may it still be read, and does \
         the caller hold a key of its group. Read under the caller's row security; it projects \
         no row content.",
    ),
    (
        "claim.rs",
        "withhold_link_words_conn",
        "WRITE path: one boolean about the claims at the two ends of a link, on the transaction \
         that is about to write it: is either sealed. It decides which of the caller's own \
         properties are stored. Read under the caller's row security; it projects no row \
         content.",
    ),
    (
        "claim.rs",
        "withhold_patched_link_words_conn",
        "WRITE path: the ends of the ONE link the caller's patch names, read under the caller's \
         row security for `withhold_link_words_conn` above and not returned.",
    ),
    (
        "claim.rs",
        "refuse_uncommitted_claims",
        "WRITE path: under the claims' row locks, on the transaction of the act that is about to \
         supersede or consolidate them (supersede_act_conn, evolve_step_conn, \
         consolidate_act_conn, lock_dedup_sources_conn): the id of the first current one that \
         is not committed, and whether it was rejected. Read under the caller's row security, so \
         it names only a claim the caller can read, among the ids the caller sent.",
    ),
    (
        "claim.rs",
        "migrate_superseded_edges_conn",
        "WRITE, privileged only (refuses otherwise). Re-points the retired claim's edges onto the \
         replacement on the maintenance connection; its read verifies the committed act.",
    ),
    (
        "claim.rs",
        "retired_steps",
        "WRITE path, on the privileged maintenance connection: which of the claims an edge \
         migration is retiring are workflow steps. `migrate_superseded_edges`, \
         `repair_marked_duplicate` and `migrate_consolidated_edges` ask it before they re-point; \
         the ids choose which edges stay and are returned to no caller. It also reads the \
         agent-less `cascade.moved_step` rows an earlier run of the same replacement wrote.",
    ),
    (
        "claim.rs",
        "record_moved_steps",
        "WRITE, on the privileged maintenance connection only (117 refuses a `cascade.*` row \
         from any other session): the agent-less `cascade.moved_step` row that lets a replay \
         classify a retired step as the first run did. Returns nothing.",
    ),
    (
        "claim.rs",
        "migrate_superseded_edges",
        "WRITE. The two edge-migration statements, unchecked; called only after the caller \
         established the privilege and the supersession. Its reads classify the pair (a shared \
         step lineage; a non-public old claim, OD-32) for the statements that follow.",
    ),
    (
        "claim.rs",
        "non_public_frozen_relationships",
        "WRITE-path probe, privileged only through its callers (`migrate_superseded_edges`, \
         `repair_marked_duplicate`). Reads the retired claim's own `visibility` to decide which \
         relationships its edge migration leaves on it (OD-32); returns a relationship list, \
         never row content, and is no disclosure to a caller.",
    ),
    (
        "claim.rs",
        "consolidate_act_conn",
        "WRITE. The consolidation's act (lock the sources, insert the merged claim, retire the \
         sources, insert the `supersedes` edges) on the caller's stamped transaction; authorised \
         by claims_tenancy's / edges_tenancy's WITH CHECK. Its reads are the sources' FOR UPDATE \
         lock, the membership check and the idempotency probe, all of rows it is about to write.",
    ),
    (
        "claim.rs",
        "evolve_step_conn",
        "WRITE. `evolve_step`'s body on the caller's transaction (the request paths stamp it with \
         the author's viewer, so migration 122's claims trigger sees the writing principal). Its \
         one read is the parent's FOR UPDATE lock probe, of the row it is about to write.",
    ),
    (
        "claim.rs",
        "migrate_consolidated_edges_conn",
        "WRITE, privileged only (refuses otherwise). Re-points the retired sources' live edges \
         onto the merged claim on the maintenance connection; its read verifies the committed \
         act.",
    ),
    (
        "claim.rs",
        "migrate_consolidated_edges",
        "WRITE. The consolidation's edge-migration statements, unchecked; called only after the \
         caller established the privilege and the committed merge.",
    ),
    (
        "claim.rs",
        "mark_duplicate_act_conn",
        "WRITE. The dedup's act (mark the duplicate) on the caller's stamped transaction; \
         authorised by claims_tenancy's WITH CHECK. Its reads are the two claims' existence / \
         lock probes and the FA07 binding probe, which projects only a boolean.",
    ),
    (
        "claim.rs",
        "mark_duplicate_act",
        "WRITE. The act's checks and single claims UPDATE; the caller owns the stamped \
         transaction, and claims_tenancy's WITH CHECK authorises it.",
    ),
    (
        "claim.rs",
        "mark_duplicate_act_attributed_conn",
        "WRITE. mark_duplicate_act_conn with the caller's provenance on the identity edge; the \
         same act on the caller's stamped transaction, authorised by claims_tenancy's and \
         edges_tenancy's WITH CHECK.",
    ),
    (
        "claim_retraction.rs",
        "retract_act_conn",
        "WRITE. Migration 398's retraction act on the caller's stamped transaction (the \
         server agent's on the MCP claims:admin borrow): its two claim reads decide the act \
         (currency, the FA04 predicate) and answer an unreadable claim as NotFound; \
         claims_tenancy's UPDATE policy authorises the retirement, as for supersede_act_conn \
         and mark_duplicate_act_conn; the retracted_by edge is attested at INSERT.",
    ),
    (
        "claim_retraction.rs",
        "retraction_recorded_conn",
        "MAINTENANCE. The retraction cascade's re-check of the committed act, on the \
         maintenance connection (admin_cascade::apply_after_retraction); returns one boolean, \
         no row content.",
    ),
    (
        "claim.rs",
        "lock_dedup_sources_conn",
        "WRITE. Locks (FOR NO KEY UPDATE) the claims a batch of dedup acts will mark, and their \
         canonical, on the caller's stamped transaction, so the lock takes claims_tenancy's UPDATE \
         policy; it projects only each locked row's own supersedes pointer and is_current, which \
         the acts re-check.",
    ),
    (
        "claim.rs",
        "mark_duplicate_with_repair_attributed_conn",
        "WRITE, privileged only (refuses otherwise). mark_duplicate_with_repair_conn with the \
         caller's provenance; act and repair in one transaction on the maintenance connection.",
    ),
    (
        "claim.rs",
        "session_may_unmark_conn",
        "READ of the session's own write authority (`epigraph_session_writes_node`) over two \
         claims the caller already read through its viewer, plus the canonical's visibility; \
         projects one boolean, no tenant content.",
    ),
    (
        "claim.rs",
        "reverse_marked_duplicate",
        "WRITE. The reversal's statements, unchecked; called only after the caller established \
         the privilege.",
    ),
    (
        "claim.rs",
        "repair_marked_duplicate_conn",
        "WRITE, privileged only (refuses otherwise). The dedup's repair on the maintenance \
         connection; its read verifies the committed act.",
    ),
    (
        "claim.rs",
        "repair_marked_duplicate",
        "WRITE. The dedup repair's statements, unchecked; called only after the caller \
         established the privilege and the act.",
    ),
    (
        "claim.rs",
        "regenerate_superseded_edge_factors_conn",
        "WRITE into `factors`, privileged only (refuses otherwise). The supersede cascade's \
         factor mint for the edges its migration just moved (supersede SPEC §11 K3), on the \
         maintenance connection; `factors` has no row security and the edge ids are the \
         migration's own output.",
    ),
    (
        "claim.rs",
        "backfill_legacy_dedup_identity_edges_conn",
        "WRITE, privileged only (refuses otherwise). The operator backfill of the identity \
         edge of legacy fuzzy_dedup_claims duplicates; its selection over claims and edges is \
         corpus-wide by design and runs on the maintenance connection.",
    ),
    (
        "claim.rs",
        "require_privileged_session",
        "Reads no table and filters nothing: it asks the session one boolean, \
         `epigraph_session_is_privileged_writer()`, before a privileged-only write.",
    ),
    (
        "match_candidate.rs",
        "upsert_conn",
        "WRITE. The matcher's upsert of one `match_candidates` row, a table with no tenancy \
         columns to filter on, on the caller's transaction so the candidate commits with its \
         edge. It returns only that row's id, verdict, rationale and whether it was already \
         decided, to the caller that wrote them.",
    ),
    (
        "match_candidate.rs",
        "clear_words_of_sealed_conn",
        "WRITE: clears the verifier's words from the candidates of the claims a seal covers and \
         from the links the matcher wrote to them, and returns a count. Called only by \
         `seal_claims_conn`, bounded to the claims it sealed, in its maintenance transaction.",
    ),
    (
        "match_candidate.rs",
        "clear_link_words_conn",
        "WRITE: the part of `clear_words_of_sealed_conn` that covers the links, for the same \
         claims, in the same transaction; it returns a count.",
    ),
    (
        "match_candidate.rs",
        "retire_conn",
        "WRITE, privileged only (refuses otherwise). The whole retirement (the flip to stale and \
         its cascade) on the maintenance connection; migration 118 reserves the flip to a \
         privileged session.",
    ),
    (
        "match_candidate.rs",
        "mark_retired_on",
        "WRITE. `retire_conn`'s act: lock, check the requested status and flip one \
         `match_candidates` row, a table with no tenancy columns to filter on; called only on a \
         privileged session.",
    ),
    (
        "match_candidate.rs",
        "retract_candidate_edges",
        "WRITE. The cascade's statements, unchecked; called only on a privileged session, \
         after its caller verified the privilege.",
    ),
    (
        "match_candidate.rs",
        "get_conn",
        "`get` on the caller's connection: one `match_candidates` row by id, a table with no \
         tenancy columns to filter on. `decide_candidate` uses it for a `claims:admin` retire and \
         for the read-back of a row it just decided; every other arm reads through \
         `get_readable_conn`, which takes the viewer.",
    ),
    (
        "match_candidate.rs",
        "reject_if_pending_conn",
        "WRITE. The conditional flip of one `match_candidates` row to `rejected`; the table has \
         no tenancy columns to filter on. Its caller read the candidate through the viewer first \
         (`get_readable_conn`).",
    ),
    (
        "match_candidate.rs",
        "promote_if_pending_conn",
        "WRITE. The conditional flip of one `match_candidates` row (no tenancy columns to filter \
         on) and the matcher edge between the two claims the flipped row names (`RETURNING`), \
         on the CALLER's connection. That is the point of the form: the edge's owner is \
         derived from its claims by migration 070's trigger, so the caller passes a transaction \
         stamped from the deciding agent and `edges_tenancy`'s WITH CHECK decides admission. \
         The caller's viewer-filtered `are_all_current` guard runs on the same transaction. Its \
         one read, of the two endpoints' `properties->>'level'` (the structural-endpoint \
         refusal), runs on that same connection, so row security admits exactly the claims \
         the caller may read and it projects only their ids.",
    ),
    (
        "match_candidate.rs",
        "current_decision",
        "READ of one `match_candidates` row's status and verdict, a table with no tenancy \
         columns to filter on, after a conditional decide matched no row (refusal message; lost \
         decision vs re-scored verdict); the caller already read the same row by id \
         (`MatchCandidateRepo::get`).",
    ),
    (
        "match_candidate.rs",
        "require_privileged",
        "Reads no table and filters nothing: it asks the session one boolean, \
         `epigraph_session_is_privileged_writer()`, before a privileged-only write.",
    ),
    (
        "claim.rs",
        "mark_duplicate_with_repair_conn",
        "WRITE. `mark_duplicate_with_repair`'s body on a caller's connection; `begin()` inside it \
         is a SAVEPOINT there. Its reads are the existence/lock probes of the two claims it is \
         about to mutate, authorised by claims_tenancy on the caller's stamped connection.",
    ),
    (
        "edge.rs",
        "create_if_absent_conn",
        "WRITE. The one dedup probe + INSERT behind create_if_not_exists_conn (in-force rows, \
         migration 120) and create_if_absent_including_retracted_conn (any row). The probe is \
         the VISIBILITY-EXEMPT write-path read `create_or_get` documents (it must see an \
         existing edge regardless of who asks, or the get half becomes a duplicate create); the \
         INSERT is authorised by edges_tenancy's WITH CHECK.",
    ),
    (
        "edge.rs",
        "link_after_pair_refusal",
        "WRITE-PATH READ, crate-private: what a create-or-get answers once a pair index refused its \
         INSERT. Delegates the read to `readable_pair_link` and the error to `pair_refusal`.",
    ),
    (
        "edge.rs",
        "pair_refusal",
        "WRITE-PATH READ, private: which refusal text a pair index's 23505 gets. It returns no \
         row, only whether `readable_pair_link` found one.",
    ),
    (
        "edge.rs",
        "readable_pair_link",
        "WRITE-PATH READ, private: the in-force link on the very pair the caller's INSERT \
         collided with. The session's row security IS the bound here: a link the caller cannot \
         read must come back as no row, so that the refusal says nothing of it.",
    ),
    (
        "edge.rs",
        "create_if_absent_including_retracted_conn",
        "WRITE. create_if_absent_conn with a retracted row counting as present, for an \
         idempotent ingestion / decomposition RE-RUN that must never resurrect an edge its owner \
         or the administrative cascade retracted. Same exempt probe, same WITH CHECK.",
    ),
    (
        "edge.rs",
        "withdraw_edge_bbas_conn",
        "WRITE (batch W12b, migration 120): an edge owner's withdrawal of its own edge. Reads only \
         the edge-factor perspective's existence and the edge's own `valid_to` / owner for the \
         edge the caller's act just wrote; records the `edge_retract` deferral through 120's \
         definer and deletes the session's OWN edge-keyed BBAs (session write predicate).",
    ),
    (
        "edge.rs",
        "remove_withdrawn_edge_bbas_conn",
        "WRITE on the MAINTENANCE connection only (the `edge_retract` replay and the one-shot \
         sweep): administrative by design, so it filters nothing; state-derived.",
    ),
    (
        "edge.rs",
        "unretract_at_stamp_conn",
        "WRITE on the MAINTENANCE connection only: the stamp-checked inverse of `retract_by_id` \
         that an operator undo manifest replays (the reverse of the edge-repair verbs). It reads \
         nothing for display; its one UPDATE on `edges` clears `valid_to` only where the row \
         still carries exactly the retraction stamp the manifest recorded, so an edge retracted \
         again since, or never retracted by that act, is left alone and reads back as `false`. \
         Migration 117's owner-scoped UPDATE would match no row on an application session, which \
         is why the act runs on the maintenance connection and a viewer would be the wrong bound.",
    ),
    (
        "edge.rs",
        "withdrawn_edges_with_bbas_conn",
        "READ on the MAINTENANCE connection only: the one-shot legacy sweep's candidates across \
         every owner, which a viewer would hide from it.",
    ),
    (
        "edge.rs",
        "create_if_not_exists_conn",
        "WRITE. `create_if_not_exists` on a caller's connection so an ingest's edges ride the \
         same transaction as the claims they join. Its dedup probe is the VISIBILITY-EXEMPT \
         write-path read `create_or_get` already documents (it must see an existing edge \
         regardless of who asks, or the get half becomes a duplicate create); the INSERT is \
         authorised by edges_tenancy's WITH CHECK.",
    ),
    (
        "countersign.rs",
        "countersign_conn",
        "WRITE. Calls migration 208's epigraph_countersign_authorship definer on the CALLER's \
         stamped transaction; the definer reads the caller from the session principal and acts \
         only on authorship rows naming the caller (or an agent it is the live operator of), \
         returning only those rows' ids. It reads nothing for display.",
    ),
    (
        "claim_ingest.rs",
        "record_signed_conn",
        "WRITE. The document walk's paper -ingested_claim-> claim record (which ingest created \
         the claim, and every later one), on the ingest's own transaction, deduplicated on \
         (paper, claim, properties->>'ingested_by'). Its dedup probe on edges is the same \
         VISIBILITY-EXEMPT write-path read as create_processed_by_stamp_if_absent_conn (it \
         must see an existing record whoever asks, or a re-run writes a duplicate); the INSERT \
         goes through EdgeRepository::create_signed_conn and is authorised by edges_tenancy's \
         WITH CHECK.",
    ),
    (
        "claim_withdrawal.rs",
        "record",
        "WRITE of one migration 395 `claim_withdrawals` row (no `visibility` / \
         `owner_group_id`; maintenance-only, REVOKE ALL from epigraph_app) on the \
         `epigraph-operator withdraw-claims` maintenance transaction. It reads nothing for \
         display; an application session is refused 42501.",
    ),
    (
        "claim_withdrawal.rs",
        "live_among",
        "READ of migration 395's maintenance-only `claim_withdrawals` (no tenancy columns, no \
         application privilege) for the operator verb's plan: which listed claims carry a live \
         withdrawal record. Only the maintenance DSN reaches it; an application session is \
         refused 42501.",
    ),
    (
        "claim_withdrawal.rs",
        "revive",
        "WRITE. `withdraw-claims-reverse` on the maintenance transaction: one statement revives \
         a claim this run withdrew and stamps its migration 395 record reverted; its probe reads \
         the claim and the record only to name why nothing was revived. Maintenance-only (the \
         record table grants the application role nothing).",
    ),
    (
        "edge.rs",
        "create_processed_by_stamp_if_absent_conn",
        "WRITE. The paper -processed_by-> agent pipeline stamp on the ingest's own transaction, \
         deduplicated on the stamp (properties->>'pipeline') so each chunk of a chunked ingest \
         records its own edge. Its dedup probe on edges is the same VISIBILITY-EXEMPT write-path \
         read as create_if_not_exists_conn (it must see an existing stamp whoever asks, or a \
         re-run writes a duplicate); the INSERT goes through EdgeRepository::create and is \
         authorised by edges_tenancy's WITH CHECK.",
    ),
    (
        "edge.rs",
        "create_symmetric_if_absent_oriented_conn",
        "WRITE. `create_symmetric_if_absent_oriented` on a caller's connection so `link_epistemic` \
         writes the edge on the same author-stamped transaction as the belief wiring keyed on its \
         id. Its dedup probe is the write-path read `create_or_get` documents (it must see an \
         existing edge whoever asks, or the get half becomes a duplicate create); the INSERT is \
         authorised by edges_tenancy's WITH CHECK on the stamped connection.",
    ),
    (
        "edge.rs",
        "create_symmetric_if_absent_row_conn",
        "WRITE. The HTTP route's form of create_symmetric_if_absent_oriented_conn (POST \
         /api/v1/edges for symmetric claim/claim relationships), returning the stored row. Same \
         argument: a write-path dedup probe plus an INSERT authorised by edges_tenancy's WITH \
         CHECK on the caller's stamped transaction.",
    ),
    (
        "edge.rs",
        "create_symmetric_if_absent_conn",
        "WRITE. `create_symmetric_if_absent` on a caller's connection, so a matcher promotion \
         writes its edge on the same transaction as the candidate's status flip \
         (`MatchCandidateRepo::promote_if_pending_conn`); the pool form delegates here. One \
         INSERT ... WHERE NOT EXISTS (any-state dedup), authorised by edges_tenancy's WITH CHECK.",
    ),
    (
        "edge.rs",
        "create_symmetric_if_absent_signed_conn",
        "WRITE. `create_symmetric_if_absent_conn` (which delegates here with no key) attested \
         at INSERT by the caller's key (backlog dae795f8): the same any-state dedup and bare \
         ON CONFLICT DO NOTHING, on the caller's connection; authorised by edges_tenancy's \
         WITH CHECK. It reads no row back to a caller.",
    ),
    (
        "edge.rs",
        "refuse_waiting_link",
        "WRITE-PATH READ. The dedup probe's second question, asked when an INSERT was suppressed or is about to repeat a link: is the row in the way a candidate waiting for review (backlog d24e7189)? It runs on the caller's stamped connection, whose row security decides which rows it sees, and answers a refusal naming only such a row.",
    ),
    (
        "edge.rs",
        "refuse_waiting_claim_link_conn",
        "WRITE-PATH READ. refuse_waiting_link for `POST /api/v1/edges` without `if_not_exists`, ahead of its INSERT on the same stamped transaction (backlog d24e7189). Same argument.",
    ),
    (
        "edge.rs",
        "create_symmetric_if_absent_returning_conn",
        "WRITE. `create_symmetric_if_absent_returning` on a caller's connection, for \
         `link_alternative`'s author-stamped transaction. Same argument as \
         create_symmetric_if_absent_oriented_conn: a write-path dedup probe plus an INSERT \
         authorised by edges_tenancy's WITH CHECK.",
    ),
    (
        "group_membership.rs",
        "count_own_revoked_rows_conn",
        "READ of `group_memberships`, and deliberately viewer-less: it is an AUTHORITY BOOTSTRAP \
         read, run before any viewer with write authority exists, on a connection stamped with \
         the agent as PRINCIPAL. The filter is migration 077's own-row arm (`agent_id = \
         epigraph_principal_id()`), which admits only that agent's rows — a spliced viewer \
         predicate could only narrow it to the same set. It returns a COUNT, never rows, and \
         its one caller is `system_agent_write_authority`, which refuses to provision when it is \
         non-zero.",
    ),
    (
        "group_membership.rs",
        "visible_personal_group_conn",
        "READ of `groups` by `did_key`, the pure-read half of `personal_group_of` (which mints on \
         a miss and is registered above for that reason). Viewer-less for the same bootstrap \
         reason as `count_own_revoked_rows_conn`: groups_tenancy on the caller's stamped \
         connection is the filter, and 'invisible here' is exactly the answer the caller needs \
         (no LIVE membership). Returns one id or None.",
    ),
    (
        "group_membership.rs",
        "agent_writes_group_conn",
        "READ of NO table directly: whether ONE named agent holds a live writer/admin \
         membership of ONE group, through migration 077's `epigraph_live_memberships` definer \
         (the read `Viewer::resolve` is built from). It answers a question about the CALLER of a \
         write, so a viewer predicate would ask about the wrong row set; it returns one boolean \
         and no row reaches a caller. Since migration 236 that definer answers only for the \
         session principal, so `conn` MUST be stamped with `agent_id` as its principal: on a \
         connection stamped as any other principal (a system agent's, say) it answers false.",
    ),
    (
        "group_membership.rs",
        "agent_admins_group_conn",
        "READ of NO table directly: whether ONE named agent holds a live admin membership of ONE \
         group, through `get_member_role_conn`'s read of `group_memberships` (no `visibility`, \
         no `owner_group_id`: nothing a Viewer predicate could filter). It answers a question \
         about the CALLER of an act, returns one boolean and no row; as for \
         agent_writes_group_conn, `conn` must be stamped with `agent_id` as its principal.",
    ),
    (
        "group_membership.rs",
        "owner_group_control_conn",
        "READ of NO table directly: the control ONE named agent holds over ONE claim's owner \
         group, from migration 077's `epigraph_live_memberships` definer (the read \
         `Viewer::resolve` is built from), the stamped `epigraph_writable_groups()` GUC and \
         migration 392's `epigraph_session_operator_teams` definer. It answers the claim-control \
         gate's question about the CALLER (`require_owner_or_admin`), on the act's own stamped \
         transaction; a spliced viewer would ask about the wrong row set, and the answer is one \
         `Option<Control>`, no row of anyone else.",
    ),
    (
        "group_membership.rs",
        "team_authority_conn",
        "READ of NO table directly: ONE (group, agent) pair's live role and live operator, \
         through migration 431's `epigraph_team_authority` definer. Its gate is the CALLER, not \
         the row: the definer answers only a registered team-authority reader or a live admin \
         of the group (the session principal) and refuses everyone else, writing one audit row \
         per call. It returns one row and lists nothing, so a viewer predicate has no row set \
         to filter.",
    ),
    (
        "group_membership.rs",
        "session_admits_group_write_conn",
        "READ of NO table: `epigraph_bypass() OR $1 = ANY(epigraph_writable_groups())` over the \
         caller's own connection, the predicate `edges_tenancy`'s WITH CHECK applies to a row \
         owned by the group (the session login and the stamped GUC). There is no FROM for a \
         viewer marker; the question is what the connection carries, as for \
         session_can_write_group_conn.",
    ),
    (
        "group_membership.rs",
        "session_can_write_group_conn",
        "READ of NO table: it evaluates `$1 = ANY(epigraph_writable_groups())` over the \
         caller's stamped connection, i.e. the `epigraph.writable_group_ids` GUC (migration 067), \
         which is the exact predicate migration 077's `WITH CHECK (owner_group_id = \
         ANY(epigraph_writable_groups()))` applies to every write on that connection. There is \
         no FROM for a viewer marker to splice into, and a `&Viewer` would be the set a stamp \
         was COMPUTED from, not the set the connection CARRIES — the question is the latter. \
         Unstamped, the function is `{}` and the answer is false: it fails closed. Its caller is \
         `IngestTx::owner_decl`, which refuses the ingest when it is false.",
    ),
    // ── Backlog 323773fe: the group management routes moved off the raw pool
    // onto the caller's stamped connection. None of the three group tables
    // carries `visibility` / `owner_group_id` (they are not in migration 062's
    // tier_a array), so no Viewer predicate exists to splice; each one's control
    // is its own migration-077 policy, evaluated on the CONNECTION. The pool
    // forms now delegate here.
    (
        "group.rs",
        "create_with_admin_conn",
        "WRITE. The group row, its epoch 0 and the creator's admin membership for POST \
         /api/v1/groups, on the caller's stamped transaction. groups_tenancy's WITH CHECK admits \
         `created_by_agent_id = epigraph_principal_id()` and the two child rows are admitted by \
         `epigraph_is_group_creator`'s empty-roster arm (migrations 077/092), all against the \
         CONNECTION's stamp; an INSERT has no read for a viewer marker to filter.",
    ),
    (
        "group.rs",
        "get_by_id_conn",
        "READ of one `groups` row by id. `groups` has neither `visibility` nor `owner_group_id` \
         (schema_contract.rs pins its columns), so there is no predicate a Viewer could be spent \
         on; groups_tenancy on the CONNECTION shows a stamped session the groups it is a live \
         member of, and the group routes have already checked that membership on the same \
         connection.",
    ),
    (
        "group_key_epoch.rs",
        "get_current_epoch_conn",
        "READ of `group_key_epochs`, which carries neither `visibility` nor `owner_group_id`. Its \
         control is migration 077 section 8's group_key_epochs_tenancy policy (live members of \
         the group), which selects on the CONNECTION; the read route calls it on the stamped \
         connection its membership check ran on.",
    ),
    (
        "group_key_epoch.rs",
        "lock_current_epoch",
        "LOCK of one group's unrevoked `group_memberships` rows, then of its current \
         `group_key_epochs` row, for `rotate_conn` and `add_member_conn` (crate-private). Neither \
         table carries `visibility` or `owner_group_id`, and narrowing the lock to a viewer's \
         rows would let a rotation and a member write pass each other. Both routes have checked \
         group admin on the same stamped transaction, and migration 077's policies on the two \
         tables select on that CONNECTION.",
    ),
    (
        "group_membership.rs",
        "add_member_conn",
        "WRITE. One `group_memberships` INSERT for POST /api/v1/groups/:id/members, on the \
         caller's stamped transaction after `require_group_admin_conn` on the same connection, \
         once the roster and epoch locks are held and the named epoch is the current one. \
         group_memberships_tenancy's WITH CHECK (`epigraph_is_group_admin`, keyed on the \
         stamped principal) is the control; an INSERT has no read for a viewer marker to filter.",
    ),
    (
        "group_membership.rs",
        "insert_member",
        "WRITE. The INSERT of `add_member_conn`, private to the repository and under the same \
         control; `add_member`, which seeds rosters, is its other caller.",
    ),
    (
        "group_membership.rs",
        "get_members_conn",
        "READ of a group's live roster for GET /api/v1/groups/:id. `group_memberships` carries \
         neither `visibility` nor `owner_group_id`, and narrowing the roster to the viewer's own \
         row would make `member_count` wrong; the route has checked live membership on the same \
         stamped connection, and group_memberships_tenancy selects on that CONNECTION.",
    ),
    (
        "group_membership.rs",
        "is_member_conn",
        "READ answering the authorization question itself (is this agent a live member of THIS \
         group) for GET /api/v1/groups/:id, on the caller's stamped connection. \
         `group_memberships` has no tenancy column for a Viewer to filter on; on an unstamped \
         connection group_memberships_tenancy shows no row and the answer fails closed.",
    ),
    (
        "group_membership.rs",
        "revoke_member_unless_last_admin_conn",
        "WRITE. The last-admin-guarded revoke and its re-key mark (`group_memberships`, \
         `groups`, `group_key_epochs`) on the caller's stamped transaction, with the roster \
         lock held until that caller commits. None of the three tables carries a tenancy column \
         for a Viewer to filter on; the membership and epoch writes are controlled by their \
         migration-077 policies, evaluated on the CONNECTION, and the `groups` mark by migration \
         181's definer, which admits only a live admin of that group (keyed on the stamped \
         principal). The route has checked the caller's admin role on the same connection.",
    ),
    (
        "group_membership.rs",
        "lock_operator_links",
        "Not a read: migration 107's link advisory lock (`pg_advisory_xact_lock` on \
         `hashtext('epigraph.operator_links')`), taken exclusively by the membership revokes so a \
         writer revoke, which ends an acting operator link, is serialised against an act that \
         read the link under the shared lock (backlog f1438bfb). No table is touched.",
    ),
    // ── Backlog 850dcc61: the entity-mention and triple batch WRITES moved off
    // the raw pool onto the route's stamped transaction.
    (
        "triple.rs",
        "batch_create_mentions",
        "WRITE of `entity_mentions` rows on the caller's connection, which \
         `routes/entities.rs::batch_create_mentions` stamps with the caller's viewer AFTER it has \
         resolved every target claim through that viewer (`ClaimRepository::write_target_of`) \
         and refused a claim whose owning group is not writable. Each row inherits its claim's \
         tenancy (migrations 070/074) and `entity_mentions_tenancy`'s WITH CHECK applies on the \
         stamped connection. An INSERT has no read for a viewer marker to filter.",
    ),
    (
        "triple.rs",
        "batch_create_triples",
        "WRITE of `triples` rows on the caller's connection, which \
         `routes/entities.rs::batch_create_triples` stamps with the caller's viewer AFTER it has \
         resolved every target claim through that viewer (`ClaimRepository::write_target_of`) \
         and refused a claim whose owning group is not writable. Each row inherits its claim's \
         tenancy (migrations 070/074) and `triples_tenancy`'s WITH CHECK applies on the stamped \
         connection. An INSERT has no read for a viewer marker to filter.",
    ),
    (
        "claim.rs",
        "create_signed_conn",
        "WRITE. The signed twin of the unsigned form above it (backlog 4ff87716): the same INSERT plus the claim's v1 signature and signer_id, gated by v1_claim_signature_to_store; nothing to filter, and the INSERT is authorised by claims_tenancy's WITH CHECK on the caller's stamped connection.",
    ),
    (
        "claim.rs",
        "create_signed_reporting_conn",
        "WRITE. create_signed_conn's body, also returning whether THIS call inserted the row (the document walk decides whether it created an atom from that, never from the row): the same dedup probes and INSERT; nothing to filter, and the INSERT is authorised by claims_tenancy's WITH CHECK on the caller's stamped connection.",
    ),
    (
        "claim.rs",
        "create_with_id_or_readable_twin_conn",
        "WRITE. create_with_id_if_absent_signed_conn under a derived id that another claim may hold: when nothing was inserted, it returns the id if the session reads that row, else a row with the same content in the declaration's own tenancy, else it inserts under a fresh id. Its two finds are VISIBILITY-EXEMPT write-path probes under row security on the caller's stamped connection; it returns an id and whether this call inserted it, and nothing says that an id was held by a row the session cannot read.",
    ),
    (
        "claim.rs",
        "create_with_id_if_absent_signed_conn",
        "WRITE. The signed twin of the unsigned form above it (backlog 4ff87716): the same INSERT plus the claim's v1 signature and signer_id, gated by v1_claim_signature_to_store; nothing to filter, and the INSERT is authorised by claims_tenancy's WITH CHECK on the caller's stamped connection.",
    ),
    (
        "edge.rs",
        "create_if_absent_including_retracted_signed_conn",
        "WRITE. The INSERT-time signed twin (ruling R-50) of the unsigned edge primitive of the same name without `_signed`: identical dedup probe (the VISIBILITY-EXEMPT write-path read) and INSERT, plus the attestation columns; the INSERT is authorised by edges_tenancy's WITH CHECK on the caller's connection.",
    ),
    (
        "edge.rs",
        "create_if_absent_for_ingest_principal_signed_conn",
        "WRITE. The document ingest's per-principal dedup and signed INSERT (one row of a fact per \
         ingest principal): the shared create-if-absent primitive with a VISIBILITY-EXEMPT \
         write-path probe that also reads the marker's principal, plus the attestation columns; \
         the INSERT is authorised by edges_tenancy's WITH CHECK on the caller's connection.",
    ),
    (
        "ingest_written.rs",
        "create_ingest_written_edge_if_absent_conn",
        "WRITE. The document ingest's marked writer: \
         create_if_absent_for_ingest_principal_signed_conn (a VISIBILITY-EXEMPT dedup probe and \
         INSERT, one row of a fact per ingest principal, authorised by edges_tenancy's WITH \
         CHECK on the walk's stamped transaction) with the ingest-written marker added and \
         migration 198's transaction-local declaration set around that INSERT only. Reads \
         nothing a viewer could filter; the walk spends its viewer on the stamp.",
    ),
    (
        "ingest_written.rs",
        "create_ingest_author_edge_if_absent_conn",
        "WRITE. create_ingest_written_edge_if_absent_conn for an author's `authored` edge, with \
         the ingest's author record inside the marker (backlog def105f5); the same one writer.",
    ),
    (
        "ingest_written.rs",
        "write_ingest_edge_conn",
        "WRITE. The one body behind create_ingest_written_edge_if_absent_conn and \
         create_ingest_author_edge_if_absent_conn: the marked INSERT on `edges`, authorised by \
         edges_tenancy's WITH CHECK on the walk's stamped transaction; it reads nothing a viewer \
         could filter.",
    ),
    (
        "ingest_author.rs",
        "key_holder_conn",
        "UNTENANTED. The public `agents` row holding a public key, or one group's own author \
         node by its scoped key (backlog def105f5): `agents` has no visibility column, and its \
         row security (migration 405) hides another group's node from the walk's stamped \
         transaction. Returns an id and the stored name, which the ingest compares with the \
         document's own spelling and never outputs.",
    ),
    (
        "ingest_author.rs",
        "group_name_node_conn",
        "UNTENANTED. `key_holder_conn` twice (backlog 34864fb5): one group's own author node by \
         its group key, then by its name key. The stored name is compared and never returned.",
    ),
    (
        "ingest_author.rs",
        "create_group_name_node_conn",
        "WRITE. `create_group_author_conn` under the key `group_name_node_conn` looks for \
         (backlog 34864fb5); row security on the stamped connection decides it.",
    ),
    (
        "ingest_author.rs",
        "public_name_node_conn",
        "READ with a Viewer of its own: `Viewer::public_only()`, whoever asks, so every caller \
         gets one answer. It returns an id; the stored name is compared and never returned.",
    ),
    (
        "ingest_author.rs",
        "create_public_name_node_conn",
        "WRITE. `create_public_identifier_conn` under the key `public_name_node_conn` looks for.",
    ),
    (
        "ingest_author.rs",
        "registered_name_conn",
        "UNTENANTED. The name an agent was registered under, from its `agent.registered` event \
         (backlog def105f5): it names no claim and no edge, so 538's policy shows it to every \
         session. Compared with the document's own \
         spelling for a node renamed since, and never output.",
    ),
    (
        "ingest_author.rs",
        "hold_identities_conn",
        "LOCK. Shared transaction advisory locks on the public author identities a document \
         ingest may credit (backlog 34864fb5); touches no table.",
    ),
    (
        "ingest_author.rs",
        "lock_identities_conn",
        "LOCK. Transaction advisory locks on the author identities an ingest is about to create \
         (backlog def105f5); touches no table.",
    ),
    (
        "ingest_written.rs",
        "record_author_replacement_signed_conn",
        "WRITE. One signed, marked `agent -author_replacement-> paper` (or, beside a legacy \
         unmarked row, `agent -authored-> paper`) INSERT through \
         EdgeRepository::create_signed_conn on the document walk's own transaction, authorised \
         by edges_tenancy's WITH CHECK. Its one read is the dedup probe that picks the shape; \
         its answer is not returned.",
    ),
    (
        "ingest_written.rs",
        "declare_ingest_authorship",
        "SESSION SETTING. Sets or clears migration 399's transaction-local declaration \
         `INGEST_AUTHORSHIP_SETTING` around record_author_replacement_signed_conn's INSERT; \
         touches no table, so there is nothing a viewer could filter.",
    ),
    (
        "claim_ingest.rs",
        "declare_ingest_record",
        "SESSION SETTING. Sets or clears migration 399's transaction-local declaration \
         `INGEST_RECORD_SETTING` (set_config(..., true)) on the caller's connection (backlog \
         9fbd69f7); touches no table, so there is nothing a viewer could filter. Called only \
         around the document ingest record's own INSERT (record_signed_conn).",
    ),
    (
        "claim.rs",
        "declare_supersede_act",
        "SESSION SETTING. Sets or clears migration 399's transaction-local declaration \
         `SUPERSEDE_ACT_SETTING` (set_config(..., true)) on the caller's connection (backlog \
         9fbd69f7); touches no table, so there is nothing a viewer could filter. Called only \
         around the supersede act's act-edge INSERT (supersede_act_conn), in a savepoint of \
         its own.",
    ),
    (
        "ingest_written.rs",
        "declare_ingest_written",
        "SESSION SETTING. Sets or clears migration 198's transaction-local declaration \
         (set_config(..., true)) on the caller's connection; touches no table, so there is \
         nothing a viewer could filter. Called only around the document ingest record's own \
         INSERT.",
    ),
    (
        "edge.rs",
        "create_if_not_exists_signed_conn",
        "WRITE. The INSERT-time signed twin (ruling R-50) of the unsigned edge primitive of the same name without `_signed`: identical dedup probe (the VISIBILITY-EXEMPT write-path read) and INSERT, plus the attestation columns; the INSERT is authorised by edges_tenancy's WITH CHECK on the caller's connection.",
    ),
    (
        "edge.rs",
        "create_processed_by_stamp_if_absent_signed_conn",
        "WRITE. The INSERT-time signed twin (ruling R-50) of the unsigned edge primitive of the same name without `_signed`: identical dedup probe (the VISIBILITY-EXEMPT write-path read) and INSERT, plus the attestation columns; the INSERT is authorised by edges_tenancy's WITH CHECK on the caller's connection.",
    ),
    (
        "edge.rs",
        "create_signed_conn",
        "WRITE. The INSERT-time signed twin (ruling R-50) of the unsigned edge primitive of the same name without `_signed`: identical dedup probe (the VISIBILITY-EXEMPT write-path read) and INSERT, plus the attestation columns; the INSERT is authorised by edges_tenancy's WITH CHECK on the caller's connection.",
    ),
    (
        "edge.rs",
        "create_symmetric_if_absent_oriented_signed_conn",
        "WRITE. The INSERT-time signed twin (ruling R-50) of the unsigned edge primitive of the same name without `_signed`: identical dedup probe (the VISIBILITY-EXEMPT write-path read) and INSERT, plus the attestation columns; the INSERT is authorised by edges_tenancy's WITH CHECK on the caller's connection.",
    ),
    (
        "edge.rs",
        "create_symmetric_if_absent_returning_signed_conn",
        "WRITE. The INSERT-time signed twin (ruling R-50) of the unsigned edge primitive of the same name without `_signed`: identical dedup probe (the VISIBILITY-EXEMPT write-path read) and INSERT, plus the attestation columns; the INSERT is authorised by edges_tenancy's WITH CHECK on the caller's connection.",
    ),
    (
        "edge.rs",
        "create_symmetric_if_absent_row_signed_conn",
        "WRITE. The INSERT-time signed twin (ruling R-50) of the unsigned edge primitive of the same name without `_signed`: identical dedup probe (the VISIBILITY-EXEMPT write-path read) and INSERT, plus the attestation columns; the INSERT is authorised by edges_tenancy's WITH CHECK on the caller's connection.",
    ),
    (
        "edge.rs",
        "symmetric_in_force_id",
        "WRITE PATH. The dedup-hit half of a symmetric edge primitive, split out so the signed and unsigned arms share it: the same VISIBILITY-EXEMPT symmetric-dedup probe the primitive always ran inside its write (it must see an existing edge whoever asks, or the get half becomes a duplicate create).",
    ),
    (
        "edge.rs",
        "symmetric_in_force_oriented",
        "WRITE PATH. The dedup-hit half of a symmetric edge primitive, split out so the signed and unsigned arms share it: the same VISIBILITY-EXEMPT symmetric-dedup probe the primitive always ran inside its write (it must see an existing edge whoever asks, or the get half becomes a duplicate create).",
    ),
    (
        "edge.rs",
        "symmetric_in_force_row",
        "WRITE PATH. The dedup-hit half of a symmetric edge primitive, split out so the signed and unsigned arms share it: the same VISIBILITY-EXEMPT symmetric-dedup probe the primitive always ran inside its write (it must see an existing edge whoever asks, or the get half becomes a duplicate create).",
    ),
    (
        "edge_signature.rs",
        "insert_attested_conn",
        "WRITE. The attested edge INSERT (ruling R-50) every signed edge twin runs: one INSERT carrying content_hash, the v1 edge signature and signer_id, re-made once over the stored row if the database rewrote a column; nothing to filter, and the INSERT is authorised by edges_tenancy's WITH CHECK.",
    ),
    (
        "edge_signature.rs",
        "insert_plan_members_by_definer_conn",
        "WRITE through migration 414's SECURITY DEFINER `epigraph_add_plan_member`: one public plan `executes` edge, attested at INSERT (the digest and v1 signature computed here, bound by the definer), re-made once over the stored row if the database rewrote a column. The definer re-checks the session principal's live workflow authority and stamps the plan's group; it returns only the row it wrote, so there is no read for a viewer to filter.",
    ),
    (
        "edge_signature.rs",
        "insert_plan_claim_link_by_definer_conn",
        "WRITE through migration 482's SECURITY DEFINER `epigraph_add_plan_claim_link`: one link between two of a plan's own claims, attested at INSERT as above. The definer re-checks the session principal's live workflow authority and stamps the source claim's group; it returns only the row it wrote or the public link already there.",
    ),
    (
        "edge.rs",
        "remove_plan_step_link_conn",
        "WRITE through migration 482's SECURITY DEFINER `epigraph_remove_plan_step_link`: the `step_follows` link a mid-chain `add_step` takes out. The definer re-checks the session principal's live workflow authority; it returns only how many links it removed.",
    ),
    (
        "edge.rs",
        "create_plan_claim_link_signed_conn",
        "WRITE PATH. A workflow edit's chain link: the ordinary signed INSERT, or 482's definer where the source claim's group is not the session's. Its one read asks only whether the target is public, to choose between them.",
    ),
    (
        "edge.rs",
        "retract_by_id",
        "WRITE. `UPDATE edges SET valid_to = now()` on one edge by primary key, on the caller's \
         stamped connection (the MCP `delete_edge` tool, the HTTP DELETE route), after \
         `refuse_plan_executes`. Authority is edges_tenancy on that connection: its USING \
         decides whether the row is reachable at all (an unreachable edge is `false`, i.e. not \
         found), and its WITH CHECK decides whether it may be kept.",
    ),
    (
        "edge.rs",
        "update_valid_to_and_properties",
        "WRITE. One `UPDATE edges` by primary key, on the caller's stamped connection (`patch_edge`, \
         the HTTP PATCH route), after `refuse_plan_executes`. edges_tenancy on that \
         connection authorises the row; an unreachable edge is `DbError::NotFound`.",
    ),
    (
        "edge.rs",
        "refuse_plan_executes",
        "WRITE GUARD (backlog 526f35fd, 8aa55f85). Reads one `edges` row by primary key, joined to \
         its source `workflows` row where the session stamp reads that row, on the caller's own \
         stamped connection, before the generic patch or retraction: refuses (WEX01) a public \
         `executes` edge of a public plan, and (WEX02) any other `executes` edge of a workflow to a \
         caller that is no live admin of the workflow's owner group. An unreadable plan row \
         answers not found. The read answers a refusal, not data.",
    ),
    (
        "edge.rs",
        "create_plan_members_by_definer_signed_conn",
        "WRITE PATH. A public plan's `executes` edges, in one migration 414 definer call, for `add_step` and the workflow ingest's refill of an existing row when the caller does not write the plan's group: per member the same VISIBILITY-EXEMPT dedup probe the edge primitives run inside a write (in force, or in any state for the ingest), then the definer write; the edges are public, so the probe reads nothing the caller could not.",
    ),    (
        "edge.rs",
        "create_plan_member_by_definer_signed_conn",
        "WRITE PATH. `add_step`'s public plan `executes` edge for a caller that does not write the plan's group (migration 414): the same VISIBILITY-EXEMPT in-force dedup probe the edge primitives run inside a write (it must see an existing edge whoever asks, or the get half becomes a duplicate create), then the definer write; the edge is public, so the probe reads nothing the caller could not.",
    ),
    // Atlas P3a (migration 197): the operator layout build's writes.
    (
        "atlas_layout.rs",
        "write_run",
        "WRITE. One Atlas layout run into the four untenanted derived tables `atlas_layout_runs`, \
         `_regions`, `_themes` and `_theme_links` (migration 197): no claim_id column, no FK to \
         claims, no visibility or owner_group_id. Every row is an aggregate of PUBLIC rows the \
         same transaction read through `read_public_inputs`, which spends its viewer and names \
         `visibility = 'public'`; the operator CLI `atlas_layout` calls it on the maintenance \
         connection, and the application role holds SELECT only on these tables.",
    ),
    (
        "atlas_layout.rs",
        "prune_runs",
        "WRITE. Deletes all but the newest N rows of the untenanted `atlas_layout_runs` \
         (migration 197), its child rows going by the FK cascade; a corpus-wide maintenance \
         statement in the operator CLI `atlas_layout`, with no claim row to filter and no tenancy \
         column to name.",
    ),
    // Backlog 67c905a3: `POST /api/v1/clusters/build-from-bridges`' writes,
    // moved out of the route onto the caller's stamped transaction.
    (
        "cluster_run.rs",
        "insert_bridge_run",
        "WRITE. One `louvain_bridge` run: a `graph_cluster_runs` row (untenanted), its \
         `graph_clusters` rows and one `claim_cluster_membership` row per paragraph the SAME \
         transaction read through `bridge_edges` / `bridge_paragraphs`, which spend the \
         caller's viewer. The one read is `sealed_among_locked_conn`'s, of the ids passed in, after \
         which the rows of sealed paragraphs are deleted again. A membership row inherits its paragraph's \
         tenancy (migration 070), so `claim_cluster_membership_tenancy`'s WITH CHECK refuses \
         (42501) a paragraph the stamp may not write, and the route answers 403.",
    ),
    (
        "cluster_run.rs",
        "gc_bridge_runs",
        "WRITE. Retention sweep: deletes all but the newest N `louvain_bridge` rows of the \
         untenanted `graph_cluster_runs`, then the `graph_clusters` / `claim_cluster_membership` \
         rows of runs that no longer exist. Returns nothing; the membership DELETE is \
         owner-scoped by row security (migration 115) and the rest goes by the FK cascade.",
    ),
    (
        "cluster_run.rs",
        "sealed_among_locked_conn",
        "LOCK of the `claims` rows a clustering run is about to place, by id and projecting \
         nothing, then a READ of `claim_encryption` that projects back ids the caller passed in. \
         Private to the crate; called by the two membership writers of the nightly run on the \
         maintenance pool, and by `insert_bridge_run` on the caller's stamped transaction. A \
         viewer-filtered answer would let the run place a sealed claim it was not told about.",
    ),
    (
        "cluster_run.rs",
        "unplace_sealed_conn",
        "WRITE. DELETE of the `claim_cluster_membership` rows a clustering run has just inserted \
         for claims that `sealed_among_locked_conn` finds sealed, by run and claim id. Private; \
         returns nothing. An unspent viewer would leave a sealed claim placed.",
    ),
    (
        "link_repeat.rs",
        "lock_symmetric_pairs_conn",
        "LOCK. Takes the transaction-scoped pair locks of the symmetric links the caller names by \
         their ends; reads no table and returns nothing.",
    ),
    (
        "link_repeat.rs",
        "lock_pairs",
        "LOCK. The body of lock_symmetric_pairs_conn: the transaction-scoped advisory locks of \
         the keys it is given, in their order. Private; reads no table and returns nothing.",
    ),
    (
        "candidate_state.rs",
        "lock_pairs_of",
        "LOCK. Hands the links a commit has already read to lock_symmetric_pairs_conn. Private; \
         reads no table and returns nothing.",
    ),
    // Atlas W2 (migration 210): the nightly's writes of a team or public map.
    (
        "atlas_map.rs",
        "write_run",
        "WRITE. Opens one unfinished `atlas_map_runs` row of one map, declared ('group', T) for a \
         team map or ('public', world) for the public map; the nightly calls it on the \
         maintenance connection, the application role holds SELECT only on the table, and its \
         `atlas_map_runs_tenancy` WITH CHECK would hold any other writer to its writable groups. \
         The one read is the `groups` kind check of the declared owner.",
    ),
    (
        "atlas_map.rs",
        "put_level",
        "WRITE. Upserts one `atlas_map_levels` document into an unfinished run, copying the \
         run's own tenancy columns (pinned by the composite FK); the nightly calls it on the \
         maintenance connection and the application role holds SELECT only on the table.",
    ),
    (
        "atlas_map.rs",
        "finish_run",
        "WRITE. Stamps one unfinished `atlas_map_runs` row finished with its level count, \
         counted over the run's own documents; the nightly calls it on the maintenance \
         connection and the application role holds SELECT only on the table.",
    ),
    (
        "atlas_map.rs",
        "fix_repeatable_read",
        "NO ROW READ. Private first half of `begin_build_snapshot`: runs `SET TRANSACTION \
         ISOLATION LEVEL REPEATABLE READ` and reads back `current_setting('transaction_isolation')`; \
         it touches no table. `begin_build_snapshot` then reads the epochs through `map_epochs`, \
         which splices the viewer.",
    ),
    // Atlas W9: the nightly's housekeeping of one map.
    (
        "atlas_map.rs",
        "prune_runs",
        "WRITE. Deletes one map's old `atlas_map_runs` rows (finished runs past the newest N, \
         unfinished runs older than the newest finished one), their levels going by the FK \
         cascade; every statement is scoped by the map's own tenancy columns, the nightly calls \
         it on the maintenance connection and the application role holds SELECT only on the \
         table.",
    ),
    // Backlog b3e39c55: the operator undo of one apply run (`atlas_meaning reverse`,
    // `atlas_links reverse`).
    (
        "atlas_map.rs",
        "delete_run",
        "WRITE. Deletes ONE finished `atlas_map_runs` row of one map by id, its levels going by \
         the FK cascade; the statement is scoped by the map's own tenancy columns, the operator \
         binaries call it on the maintenance connection after `run_for_undo` (spliced) read the \
         run on the same transaction, and the application role holds SELECT only on the table.",
    ),
    (
        "atlas_map.rs",
        "lock_map_for_publish",
        "NO ROW READ. Takes `pg_advisory_xact_lock` on a hash of the map's tenancy key so the \
         nightly and the naming step's write serialise their publish of one map; it touches no \
         table.",
    ),
    (
        "atlas_map.rs",
        "lock_all_maps_for_publish",
        "NO TENANT ROW READ. Takes lock_map_for_publish's lock for every `groups` row that can \
         have a map, for a seal on the maintenance connection; it returns nothing.",
    ),
    (
        "atlas_map.rs",
        "lock_map_for_build",
        "NO ROW READ. Takes the session-level `pg_advisory_lock` on the same key as \
         lock_map_for_publish, so an operator build and the nightly's publish of one map \
         serialise; it touches no table.",
    ),
    (
        "atlas_map.rs",
        "unlock_map_for_build",
        "NO ROW READ. Releases lock_map_for_build's session advisory lock; it touches no table.",
    ),
    // Backlog b7354adc: the three reads `AuthoredByRepository::for_claim` ran inline, split
    // out unchanged so `for_paper_ingests` (which takes the viewer and spends it on
    // `PaperRepository::ingest_principals`) shares them instead of copying them.
    (
        "authored_by.rs",
        "bound_at",
        "READ through migration 199's `epigraph_operator_bound_at` SECURITY DEFINER function: the \
         human an agent was bound to at an instant, from `operator_links` and \
         `author_binding_clients`, neither of which has `visibility` / `owner_group_id`. The \
         binding is shown to every reader of a claim (the ruled audience). Private; its callers \
         `for_claim` and `for_paper_ingests` take the viewer and pass only agents of rows the \
         viewer already read.",
    ),
    // Backlog b7354adc, migration 366: the recorded paper ingest entry.
    (
        "authored_by.rs",
        "record_paper_ingest",
        "WRITE through migration 366's `epigraph_record_paper_ingest` SECURITY DEFINER function, \
         called by the document walk on its own stamped transaction. The definer computes the \
         human and snapshot itself, refuses an agent other than the session principal, and \
         refuses a paper or workflow the session may not read (the `papers_read` / \
         `workflows_read` arms, spelled in the definer); `paper_ingest_records` has no \
         application privilege, so there is no row the caller could name to read.",
    ),
    (
        "authored_by.rs",
        "recorded_ingests",
        "READ through migration 366's PRINCIPAL-BOUND `epigraph_paper_ingest_records` SECURITY \
         DEFINER function: it answers only a session that may read the paper (the \
         `papers_read` arms, from the stamped session's groups) and nulls the snapshot for a \
         caller 161's prompt-history gate refuses. `paper_ingest_records` has no \
         `visibility` / `owner_group_id` (its tenancy is its paper's). Private; its caller \
         `for_paper_ingests` takes the viewer and passes only principals \
         `PaperRepository::ingest_principals` listed for it.",
    ),
    (
        "authored_by.rs",
        "snapshot_at",
        "READ through migration 199's PRINCIPAL-BOUND `epigraph_agent_prompt_snapshot_at` \
         SECURITY DEFINER function, the one spelling of the prompt-snapshot gate: it reads the \
         stamped session's principal and returns a row of `agent_prompt_snapshots` (no \
         `visibility` / `owner_group_id`) only to the agent's linked human and to admins. The \
         viewer is spent on the stamp; an in-query predicate has nothing to name. (The one \
         other caller of the definer, `AgentRepository::run_token_principal_pool`, passes \
         `p_open = true` to read only the attested model for the run-token grant, which never \
         returns it; a change to the audience ruling must re-check it.)",
    ),
    (
        "factor.rs",
        "promote_hypothesis_factors",
        "WRITE through migration 345's SECURITY DEFINER `epigraph_promote_hypothesis_factors` \
         on the promotion's STAMPED transaction (`AppState::write_as`): it moves one promoted \
         hypothesis's `factors` (no `visibility` / `owner_group_id`) from \
         `hypothesis_assessment` to `research_validity`, and the definer refuses a session that \
         does not write the claim's owner group (BPF01) or a claim not yet promoted (BPF02). \
         It returns a count, no row. The viewer is spent on the stamp, which the definer reads.",
    ),
    (
        "mass_function.rs",
        "promote_hypothesis_bbas",
        "WRITE through migration 422's SECURITY DEFINER `epigraph_promote_hypothesis_bbas` \
         on the promotion's STAMPED transaction (`AppState::write_as`, or the CLI's maintenance \
         connection): it moves every BBA of one promoted hypothesis from \
         `hypothesis_assessment` to `research_validity` in place, and the definer refuses a \
         session that does not write the claim (BPB01), a claim not yet promoted (BPB02) or a \
         move that would collide on `research_validity` (BPB04). It returns a count, no row. \
         The viewer is spent on the stamp, which the definer reads.",
    ),
    (
        "paper.rs",
        "set_source_digest_if_null",
        "WRITE of one `papers.source_digest` (migration 377) on the document ingest's own \
         author-stamped transaction, for the paper row that transaction just got or created in \
         its declared scope: an UPDATE guarded on `source_digest IS NULL` and on the session \
         writing the row's owner group (migration 543's policy; 377's trigger refuses moving \
         a set value), then a \
         read-back of that one row's digest, which the caller compares with the one it \
         computed. A digest, never claim content.",
    ),
    (
        "paper.rs",
        "resolve_merged_conn",
        "READ of one id through migration 406's SECURITY DEFINER `epigraph_paper_merged_into`, \
         on the caller's stamped connection: the paper a merged paper's old id names now. The \
         definer itself checks the session's read set against BOTH rows and answers NULL \
         otherwise, which this fn returns as the id it was given, the same answer as for a \
         paper never merged or an unknown id. No row or content.",
    ),
    (
        "paper.rs",
        "requires_title",
        "READ of `pg_catalog.pg_attribute` only: whether this database's `papers.title` is NOT \
         NULL. Names no row of any table, so there is nothing to filter. Called \
         by the operator's split-paper dry run.",
    ),
    (
        "agent.rs",
        "unlink_conn",
        "WRITE through migration 371's SECURITY DEFINER `epigraph_unlink_agent_identity` on the \
         caller's STAMPED transaction: the definer admits only a live instance admin read from \
         the stamped principal (AIL01). Returns the link it ended.",
    ),
    (
        "ingest_author.rs",
        "correct_name_conn",
        "WRITE through migration 556's SECURITY DEFINER `epigraph_correct_author_name` on the \
         caller's STAMPED transaction: the definer admits only a live instance admin read from \
         the stamped principal (AIL01), and answers one id for a record that is no public author \
         record and for an unknown one. Returns the two names of the record it corrected.",
    ),
    (
        "agent.rs",
        "author_key_refusal",
        "READ of one `agents` row's public key, name and ORCID (`agents_identity` is USING \
         (true), no tenancy columns) to recompute the ingest's derived author key for 371's \
         AIL03 key arms; it returns only a refusal naming the agent's id, never a row.",
    ),
    (
        "agent.rs",
        "live_links_conn",
        "READ through migration 371's SECURITY DEFINER `epigraph_agent_identity_links_of` on the \
         caller's STAMPED connection: the definer returns a live link only when the stamped \
         session may see its human named (309's `epigraph_human_named_to_viewer`), so the \
         audience is the definer's, decided on the stamp; `agent_identity_links` has no \
         `visibility` / `owner_group_id` and no application privilege.",
    ),
    (
        "agent_lookup.rs",
        "linked_identities",
        "READ of one human's live identity links through `live_links_conn` (371's \
         session-audienced definer) and their names through `AgentDisclosureRepository::names` \
         (309's disclosure), both on the caller's STAMPED connection.",
    ),
    (
        "agent_lookup.rs",
        "read",
        "`IdentityLinks::read`: the card's identity links through `live_links_conn` (371's \
         session-audienced definer) and both sides' names through \
         `AgentDisclosureRepository::names` (309's disclosure), on the caller's STAMPED \
         connection; no tenancy columns to splice.",
    ),
    (
        "submit_idempotency.rs",
        "lock",
        "LOCK only: a transaction-scoped advisory lock on (principal, key) on the packet \
         submit's STAMPED transaction (`AppState::begin_claim_write`), migration 380. It reads \
         no row and returns nothing; the key it serializes is the caller's own.",
    ),
    (
        "submit_idempotency.rs",
        "find",
        "READ of migration 380's `submit_idempotency_records` (no `visibility` / \
         `owner_group_id`) on the packet submit's STAMPED transaction: the table's row \
         security admits only rows whose `principal_id` is the session principal, so the \
         viewer is spent on the stamp and an in-query predicate has nothing more to name.",
    ),
    (
        "submit_idempotency.rs",
        "record",
        "WRITE of one migration 380 `submit_idempotency_records` row on the packet submit's \
         STAMPED transaction; the INSERT policy's WITH CHECK admits only the session \
         principal's own `principal_id`. The table has no tenancy columns; it returns only \
         whether it wrote.",
    ),
    (
        "workflow_run.rs",
        "find_own",
        "READ of one migration 425 `workflow_runs` row (no `visibility` / `owner_group_id`) \
         on the report's STAMPED transaction: the table's row security admits only rows whose \
         `principal_id` is the session principal, and the query names that principal too, so \
         the viewer is spent on the stamp.",
    ),
    (
        "frame.rs",
        "set_validated_belief_profile",
        "WRITE of one key (`belief_profile`) of one `frames.properties` row by primary key, \
         through `write_property`; it reads and returns no tenant content (only the seen and \
         changed counts of that one row). Migration 117's owner-scoped UPDATE policy on \
         `frames` gates which rows the session may change, and migration 404's guard refuses \
         an invalid object. Its only production caller is the maintenance-only operator verb \
         `epigraph-operator frame-belief-profile set`, which takes a connection so the write, \
         404's queued recompute and the read-back that refuses a write which queued nothing \
         share ONE transaction. No viewer filter to splice.",
    ),
    (
        "seal_map_rows.rs",
        "clear_labels_at_seal_conn",
        "WRITE: replaces `cluster_labels.label`, a table with no tenancy column and no policy, with \
         a placeholder for the clusters of the claims a seal just sealed. Called only by \
         `seal_claims_conn` inside its maintenance transaction. It returns nothing; a viewer-filtered answer would leave the label of a cluster whose \
         members the viewer cannot read.",
    ),
    (
        "seal_map_rows.rs",
        "clear_graph_rows_conn",
        "WRITE: replaces the labels of sealed claims' `graph_neighborhoods` rows and DELETEs those \
         claims' `claim_cluster_membership` and `claim_neighborhood_membership` rows; it returns \
         neighbourhood ids and counts. Called by `seal_claims_conn`, \
         bounded to the claims it sealed, and by `clear_sealed_conn`, both on the maintenance \
         connection. Which rows go depends on `claim_encryption`, not on who asks.",
    ),
    (
        "seal_map_rows.rs",
        "clear_atlas_text_conn",
        "WRITE, through `clear_atlas_runs`, plus the maps' `readable_set_epochs` counters; it \
         returns a count. Called by `seal_claims_conn`, bounded to the runs that drew the claims it \
         sealed, and by `clear_sealed_conn`, both on the maintenance connection. Which runs go \
         depends on `claim_encryption`, not on who asks.",
    ),
    (
        "seal_map_rows.rs",
        "clear_atlas_runs",
        "WRITE. Private body of `clear_atlas_text_conn` and `clear_atlas_run_since_conn`: replaces \
         sealed nodes' labels and every name in the `atlas_map_levels` documents, and the naming \
         record in `atlas_map_runs.params`, of runs that drew a sealed claim; it returns run ids. \
         Which runs go depends on `claim_encryption`, not on who asks.",
    ),
    (
        "seal_map_rows.rs",
        "find_sealed_labels_conn",
        "READ, the label part of `find_sealed_conn`, and what the operator's centroid pass reports in \
         its dry run: `(run, cluster)` pairs of `cluster_labels` rows, no text and no claim id, over \
         every sealed claim on the maintenance DSN. A viewer-filtered answer would leave a label \
         standing for a sealed claim the viewer cannot read.",
    ),
    (
        "seal_map_rows.rs",
        "clear_sealed_labels_conn",
        "WRITE: replaces with a placeholder the labels `find_sealed_labels_conn` reports, in a table \
         with no tenancy column and no policy, and returns their `(run, cluster)` pairs. Called by \
         `clear_sealed_conn` and by the operator's centroid pass, both under `--apply`.",
    ),
    (
        "seal_map_rows.rs",
        "find_sealed_conn",
        "READ, corpus-wide maintenance enumerator behind the operator's dry run: `(run, cluster)` \
         pairs of `cluster_labels` rows, `graph_neighborhoods` ids and two row counts, no text, \
         no claim id. It has no caller \
         to scope by, and must report exactly what `clear_sealed_conn` would clear.",
    ),
    (
        "seal_map_rows.rs",
        "clear_sealed_conn",
        "WRITE: the operator's one-off pass under `--apply` on the maintenance DSN, over every sealed \
         claim. It clears what `find_sealed_conn` reports and returns the same shape.",
    ),
    (
        "community.rs",
        "lock_communities_of_perspective",
        "The communities of one perspective with their member perspectives, locked for the \
         caller's transaction. Reads and locks `community_members` (no RLS, no tenancy columns: \
         ids only) and locks `groups` rows by id, which FORCE'd row security filters; nothing \
         reaches a response. `submit_evidence` folds each community's belief from these ids, \
         and reads the BBAs themselves through its viewer.",
    ),
    (
        "community.rs",
        "lock_members",
        "The member perspectives of the communities named, locked for the caller's transaction: \
         the two statements `lock_communities_of_perspective` (above) runs, over `groups` and \
         `community_members`, ids only, none returned to a client. `epigraph_engine::\
         scoped_belief` folds a stored community belief from them, after \
         `CommunityRepository::get_by_id` has gated the community on the caller's viewer, and \
         reads the BBAs through that viewer.",
    ),
];

/// A connection-taking repo fn must spend a viewer, or say in writing why it
/// has none.
///
/// # Why this rule exists at all
///
/// [`every_viewer_taking_repo_fn_that_runs_sql_spends_the_viewer`] inspects only
/// functions whose PARAMETER LIST mentions `Viewer`. A connection-taking
/// function that simply omits the `Viewer` parameter is therefore invisible to
/// it — and PR-23 made `*_conn` siblings the standard conversion shape for the
/// sites `epigraph-db/tests/no_unscoped_pool.rs` registers. Without this
/// rule, a sibling written without a viewer would pass BOTH controls: this file
/// would not inspect it, and the ratchet would count its call site as converted
/// because the `.db_pool` access is gone. The two together would certify
/// "converted" for a read that filters on nothing.
///
/// # The selector is the SIGNATURE, and was the NAME until this change
///
/// The rule used to be "the name ends `_conn` **and** the parameter list
/// mentions `PgConnection`". The name half was the hole, and PR-18 fell in it:
/// its third slice shipped `load_plan`, `list_plans` and `load_plan_items`
/// viewer-less and connection-taking, registered nowhere, purely because of what
/// they were called — and they were RENAMED to earn their registration rather
/// than the lint being widened. Renaming to satisfy a lint is not a fix; it
/// teaches the next author that the control is a spelling convention.
///
/// PR-18's own doc recorded the widening — "parameter list mentions
/// `PgConnection`" — as a deferred follow-up, on the grounds that it changes
/// this lint's contract across the whole repo layer and a route slice should not
/// make that decision alone. This change IS that follow-up, so the reason for
/// deferring no longer applies.
///
/// **The cost was real and is paid in [`CONN_WITHOUT_VIEWER`], not hidden.** The
/// widening surfaced **eleven** previously-unreviewed functions and the register
/// went 43 → 54. None of them changed; the scanner's vision did. Each was read
/// individually and carries its own reason naming the table.
///
/// # Measured, by this test's own rule, at the time of the widening
///
/// Eighty-one repo fns take a `PgConnection` in their parameter list: 27 take a
/// `Viewer` and the 54 below are enumerated with reasons. Fifty-two functions
/// have a name ending `_conn`, which is why a bare grep disagrees with the
/// register in both directions. At the widening it caught
/// `ClaimRepository::patch_claim_atomic_conn`, whose parameter was then a
/// `Transaction`, not a `PgConnection`, so this rule correctly skipped it. That
/// function now takes a `PgConnection` and is in the register. The grep also
/// misses all eleven of the functions the widening added. Quote the rule with the
/// number; the two are not interchangeable.
///
/// # What this rule still cannot see
///
/// Two residuals, and the second is about SCOPE rather than spelling. Naming
/// only the first would leave this paragraph asserting safety by omission — the
/// defect species this whole batch exists to remove.
///
/// 1. **Spelling.** A `Transaction` parameter, as the `patch_claim_atomic_conn`
///    case showed until it moved to a connection parameter. The generic `E: sqlx::PgExecutor<'e>` spelling is covered
///    separately by [`every_executor_taking_repo_fn_takes_a_viewer_or_is_exempt`];
///    between the two, the remaining uncovered executor spelling is the
///    transaction.
/// 2. **Scan root.** [`repo_files`] is a NON-RECURSIVE `read_dir` of
///    `crates/epigraph-db/src/repos/`, so all three registers see that directory
///    and nothing else. `repos/` has no subdirectories today, so nothing inside
///    the root is missed; but a connection-taking function written anywhere else
///    — a route, a middleware, a job, `epigraph-db/src/pool.rs` — is outside
///    every register here. Those live under their own controls, not this one.
///    Widening the root is a contract change of the same size as the name →
///    signature widening this test just made, and is left as a follow-up rather
///    than smuggled in beside it.
#[test]
fn every_conn_taking_repo_fn_takes_a_viewer_or_is_exempt() {
    let mut without: Vec<(String, String)> = Vec::new();
    let mut with_viewer = 0usize;

    for f in repo_fns() {
        // THE SIGNATURE, NOT THE NAME. `repo_fns` does not strip comments, and
        // this predicate is also what keeps a doc line that spells out a
        // signature from registering as a declaration — a `///` line quoting
        // `fn foo(` parses as a declaration whose "parameter list" is whatever
        // follows, and it will not mention `PgConnection` unless the prose
        // genuinely reproduces the whole signature.
        if !f.params.contains("PgConnection") {
            continue;
        }
        if f.params.contains("Viewer") {
            with_viewer += 1;
        } else {
            without.push((f.file, f.name));
        }
    }
    without.sort();
    without.dedup();

    // Floors, not measurements. 81 and 27 at the widening; these sit well below
    // so that a shard deleting real functions does not have to edit them, while
    // a scanner that stopped matching declarations still falls through.
    assert!(
        with_viewer + without.len() >= 60,
        "found only {} connection-taking repo fns — the scanner is not matching declarations and \
         this lint would pass vacuously",
        with_viewer + without.len()
    );
    assert!(
        with_viewer >= 15,
        "only {with_viewer} connection-taking repo fns take a Viewer. The conversion shape PR-23 \
         established has been abandoned; that is a decision, not a refactor."
    );

    let mut want: Vec<(String, String)> = CONN_WITHOUT_VIEWER
        .iter()
        .map(|(f, n, _)| ((*f).to_string(), (*n).to_string()))
        .collect();
    want.sort();

    assert_eq!(
        without, want,
        "\n\nThe set of viewer-less connection-taking repo fns changed. A `&mut PgConnection` \
         parameter is the shape a conversion shard writes when it moves a handler onto \
         `AppState::read_as` — whatever the function is CALLED — and one \
         written WITHOUT a Viewer is invisible to \
         `every_viewer_taking_repo_fn_that_runs_sql_spends_the_viewer` AND counts as converted in \
         `no_unscoped_pool.rs`. If the new function is a read, give it a `&Viewer` and splice the \
         marker. If it genuinely has nothing to filter, add it to CONN_WITHOUT_VIEWER with a \
         reason naming the table and why.\n"
    );

    for (file, name, reason) in CONN_WITHOUT_VIEWER {
        assert!(
            reason.len() > 80,
            "the reason for {file}::{name} is {} chars. State the table and why it has no \
             tenancy to filter on, not a label.",
            reason.len()
        );
    }
}

/// Repo functions generic over [`sqlx::PgExecutor`] that take NO `Viewer`, each
/// with the reason. Asserted as an exact set, in both directions, by
/// [`every_executor_taking_repo_fn_takes_a_viewer_or_is_exempt`].
///
/// It was EMPTY through PR-27, and that was the measured state rather than an
/// aspiration: all 188 functions PR-27 widened already took a `&Viewer` before
/// it widened them, and it added no new function. PR-29 added the first two
/// entries, because conversion shard 3 is the first shard whose call sites
/// bottom out in reads of tables that have no tenancy at all — PR-27 re-measured
/// only the functions that took BOTH a pool and a `&Viewer`, so a viewer-less
/// read was outside its scope by construction rather than by judgement.
///
/// Keyed on `(file, fn)` the same way [`EXPECTED_EXEMPTIONS`] and
/// [`CONN_WITHOUT_VIEWER`] are, so each entry is a visible diff naming the
/// function.
const EXECUTOR_WITHOUT_VIEWER: &[(&str, &str, &str)] = &[
    (
        "event.rs",
        "get_latest_version",
        "READ of one number, the highest `events.graph_version` of the whole log, through \
         `epigraph_events_latest_version()` (538, SECURITY DEFINER). A write counter, not a \
         row: a viewer has nothing to narrow, and over the readable rows it would be too low.",
    ),
    (
        "run.rs",
        "unknown_agents",
        "READ of which of the caller's own ids name no `agents` row. `agents` carries its own \
         row policy, so an agent the stamped session does not read is answered as unknown; no \
         column of a found one is returned. Its caller is `routes/runs.rs` (backlog 4e639884).",
    ),
    (
        "hypothesis.rs",
        "has_explicit_scope",
        "READ of one boolean: whether an analysis of this hypothesis's own experiments states \
         `scope_limitations`. `analyses` (migration 472) and `edges` are under forced row \
         security, so the stamped connection its one caller passes \
         (`epigraph_engine::hypothesis_loop::hypothesis_status`, after reading the hypothesis \
         through the viewer) decides which rows it sees. Moved from the route and the \
         `hypothesis` command (backlog 2e64b8a2).",
    ),
    (
        "analysis.rs",
        "insert",
        "INSERT of one `analyses` row. It reads nothing: 472's stamp derives the pair from \
         the conclusions and the row policy admits it only into a group the stamped session \
         writes. Widened from `&PgPool` so \
         `epigraph_engine::hypothesis_loop::analyze` files the analysis on the transaction that \
         writes its evidence, edges and BBA (backlog 2e64b8a2). SCOPE: executor only; the SQL is \
         unchanged.",
    ),
    (
        "community.rs",
        "create",
        "INSERT of a `communities` registry row (declared instance-wide), its projected group, \
         key epoch and admin membership: no row is read, so there is no predicate to splice. \
         routes/community.rs runs it on the creator's stamped transaction, where row security \
         admits the group rows to that creator only.",
    ),
    (
        "perspective.rs",
        "create",
        "INSERT INTO `perspectives` (declared instance-wide, returning the row just written), so \
         there is no predicate to splice. routes/perspective.rs runs it on the owner's stamped \
         transaction.",
    ),
    // Backlog 30c84267: the activity and conflict routes moved off the raw pool.
    (
        "activity.rs",
        "create",
        "INSERT INTO `activities` (no visibility or owner_group_id column, no row security), so \
         there is no predicate to splice. routes/activities.rs runs it on the caller's stamped \
         connection, after checking that the caller speaks for the agent it names.",
    ),
    (
        "activity.rs",
        "get_by_id",
        "READ by id of `activities` (no visibility or owner_group_id column, no row security), \
         so there is no predicate to splice. Widened so routes/activities.rs runs it on the \
         caller's stamped connection (backlog 30c84267).",
    ),
    (
        "activity.rs",
        "complete",
        "UPDATE by id of `activities` (no visibility or owner_group_id column, no row \
         security), so there is no predicate to splice. routes/activities.rs first checks that \
         the caller speaks for the activity's agent, on the same stamped transaction.",
    ),
    (
        "agent.rs",
        "merged_into",
        "READ through migration 476's app-callable definer `epigraph_agent_merged_into(agent)`: \
         one agent id, only when the stamped session may read both author records. No corpus \
         row; the caller then reads the answered id on the same stamped connection.",
    ),
    (
        "agent.rs",
        "update",
        "UPDATE by id of one `agents` row's profile columns (`agents` is not \
         tenancy-partitioned). routes/agents.rs runs it on the caller's stamped transaction, \
         where `agents_self_update` admits the caller's own row only.",
    ),
    (
        "counterfactual.rs",
        "store",
        "INSERT INTO `counterfactual_scenarios` (no tenancy columns, no row security). The \
         route first refuses a claim the caller cannot read, on the same stamped transaction, \
         and `get_for_claims` filters by both claims with the viewer (backlog 30c84267).",
    ),
    (
        "learning_event.rs",
        "insert",
        "INSERT INTO `learning_events` (no tenancy columns; 538 lets every session but an \
         elevated one append). The route writes \
         it on the stamped transaction that filed the challenge it names, and `list` filters by \
         the challenge and claims with the viewer (backlog 30c84267).",
    ),
    (
        "embedding_space.rs",
        "list",
        "READ of `embedding_spaces`, the deployment's registry of embedding spaces (migration 420): \
         a name, a model, its dimension and weights hash, and whether it is retired. It has no tenancy columns and no row \
         security, and says nothing about any claim or group.",
    ),
    // Backlog a05fa2ba: the per-space vector store (migration 420).
    (
        "embedding_space.rs",
        "by_name",
        "READ of `embedding_spaces`, the registry of embedding models. It has no tenancy columns \
         and holds no tenant data (migration 420's table comment); the application role may read \
         every row.",
    ),
    (
        "embedding_space.rs",
        "is_live",
        "READ of `embedding_spaces`, as `by_name`: whether one space is registered and not \
         retired. The registry has no tenancy columns and holds no tenant data.",
    ),
    (
        "claim_embedding.rs",
        "store_if_missing",
        "WRITE of one `claim_embeddings` row, returning only whether it was stored. It locks the \
         claim first and stores nothing for one it can see is not to be embedded. Its authority \
         is the database's: 420's row guard refuses (42501) a session that neither writes the \
         claim's owning group nor is a maintenance session.",
    ),
    (
        "workflow.rs",
        "goal_to_backfill",
        "READ of one workflow's goal by id, for the `embed_backfill` CLI on its maintenance \
         connection, as `find_needing_goal_embedding` lists them. `workflows` has row security \
         (migration 183), so an application-role session would read public rows only.",
    ),
    // Backlog 57943a39: a verifier holding key BYTES asks whether they are a
    // signature verifier.
    (
        "agent.rs",
        "key_kind_of_public_key",
        "READ of `agents`, projecting only `key_kind` for one public key the caller already holds \
         (a claim's resolved signer key, an agent OAuth client's `client_id`). Same table and \
         reason as `public_key_if_signer`: `agents` is not tenancy-partitioned (migration 077's \
         `USING (true)`), and the one column returned is what lets a signature verifier refuse \
         a key whose private half is public (`seed-derived`, migration 230).",
    ),
    // Backlog 54018ca1 (migration 239): the agent-key repo fns take a generic
    // executor so the HTTP key routes run them on the caller's stamped
    // `write_as` transaction, where 239's definers gate on the principal.
    (
        "agent_key.rs",
        "get_active_key",
        "READ of `agent_keys` for one agent's active key of one type. `agent_keys` has no tenancy columns and no row security; the key \
         routes call it after `require_self_or_admin` on the caller's stamped transaction, and \
         a key's public half is what verifiers already resolve.",
    ),
    (
        "agent_key.rs",
        "get_by_id",
        "READ of one `agent_keys` row by id. `agent_keys` has no tenancy columns and no row security; the revoke route calls it after \
         `require_self_or_admin` on the caller's stamped transaction and refuses a key of \
         another agent.",
    ),
    (
        "agent_key.rs",
        "rotate",
        "WRITE through `epigraph_agent_key_rotate` (migration 239): retires a key and records \
         its successor in one definer call. `agent_keys` has no tenancy columns and no row security; authority is the definer's: \
         maintenance-only EXECUTE plus 161's attested-type guard, so an application session is \
         refused in the database whatever viewer it carries.",
    ),
    (
        "agent_key.rs",
        "update_status",
        "WRITE through `epigraph_agent_key_set_status`, whose 239 body admits only a \
         privileged session, the key's own agent (the stamped principal) or an admin (AK03, \
         42501). `agent_keys` has no tenancy columns and no row security; the gate is the stamped principal, not a viewer filter.",
    ),
    // OWN-19: the two reads `Viewer::resolve` is built from take a generic
    // executor, so `Viewer::resolve_conn` can run them on the transaction the
    // resolved viewer is about to stamp.
    (
        "group_membership.rs",
        "list_live_for_agent",
        "READ of NO table directly: the live `(group_id, role)` rows of ONE named principal, \
         through migration 077's `epigraph_live_memberships` definer. It is what a Viewer is \
         built FROM, so it runs before one exists and cannot take one. The filter is the \
         definer's: since migration 236 it answers only for the session principal, which the \
         statement itself stamps as `agent_id`, so it can return no other agent's rows and no \
         tenanted content.",
    ),
    (
        "group_membership.rs",
        "list_operator_readable_teams",
        "READ of NO table directly: the team ids ONE named principal reads through its live \
         human, from migration 234's `epigraph_readable_teams` definer (`via = 'operator'`). As \
         `list_live_for_agent`, it is half of the read a Viewer is built FROM, so none exists \
         yet; since migration 346 the definer answers only for the session principal, which the \
         statement itself stamps as `agent_id`. It returns group ids, never tenanted content.",
    ),
    // Atlas P3a (migration 197): untenanted layout reads. Each is ONE statement
    // over `atlas_layout_*` (no claim_id, no FK to claims, no visibility or
    // owner_group_id) and `claim_themes` (no visibility or owner_group_id
    // column either: whether a theme is shown is decided per viewer from its
    // readable current members, as `ClaimThemeRepository::list_summaries`
    // decides it). That per-viewer decision is made before each is called, by
    // `visible_themes` / `any_visible_member`, which splice the viewer onto
    // `claims`.
    (
        "atlas_layout.rs",
        "run",
        "Reads one `atlas_layout_runs` row (the named run or the latest) with the public row of \
         `readable_set_epochs`, a staleness probe over `claim_themes.created_at` and the run's \
         own `atlas_layout_themes` count. The `atlas_layout_*` tables have no visibility or \
         owner_group_id column, the public epoch row is readable by every caller, the run row \
         carries no claim content or claim id, and the epoch number itself is not returned \
         (only whether it still equals the run's). Same reason class as cluster_run.rs \
         `latest`; the layout routes then read the run's contents through the caller's viewer.",
    ),
    (
        "atlas_layout.rs",
        "resolve_sides",
        "Resolves the two ids of a `/graph/links` request in one statement: a region id of the \
         run to its shared themes (`atlas_layout_themes`), else a `claim_themes` id to itself. \
         Neither table carries tenancy columns, and the answer is theme ids only. The route \
         refuses either side unless `any_visible_member` (spliced onto `claims`) finds a current \
         member the caller can read, with the same 404 as an id that names nothing.",
    ),
    (
        "atlas_layout.rs",
        "region_rows",
        "Reads the `atlas_layout_regions` rows of one run (ordinal, label, x, y, r): shared \
         positions computed from public rows only, with no visibility or owner_group_id column. \
         The caller (`overview`, `region_detail`) keeps only regions holding a theme the viewer \
         can read, as decided by the spliced `visible_themes`.",
    ),
    (
        "atlas_layout.rs",
        "theme_rows",
        "Reads `claim_themes` labels (no tenancy columns; which themes a viewer may see is \
         decided from readable members, as `list_summaries` decides it) and the \
         shared `atlas_layout_themes` position for theme ids the caller already established the \
         viewer can see through the spliced `visible_themes`; neither table has a visibility or \
         owner_group_id column, and no claim row is read.",
    ),
    (
        "atlas_layout.rs",
        "region_bundle_rows",
        "Sums `atlas_layout_theme_links` (public link counts the build stored) into region-pair \
         bundles over a theme set BOUND by the caller: the viewer's visible shared themes from \
         the spliced `visible_themes`, both themes of every pair required in it. The layout \
         tables have no visibility or owner_group_id column; no claim or edge row is read.",
    ),
    (
        "atlas_layout.rs",
        "region_link_rows",
        "Sums `atlas_layout_theme_links` into a region's theme pairs and theme-to-region stubs \
         over a theme set BOUND by the caller: the viewer's visible shared themes from the \
         spliced `visible_themes`, both themes of every pair required in it. The layout tables \
         have no visibility or owner_group_id column; no claim or edge row is read.",
    ),
    // ── Batch B1 (rulings R-22, R-36): derivation scope and same-human owners.
    (
        "agent.rs",
        "humans_of",
        "READ through migration 149's definer `epigraph_human_of(agent, live)` over a list of \
         agent ids (ruling R-36: which human each BBA's writer acts for). It touches no table \
         itself and returns agent -> human ids, the same answer `human_of` gives one at a time; \
         `agents` and the binding tables are identity data, not tenant content.",
    ),
    (
        "agent.rs",
        "speaks_for",
        "READ, no SQL of its own: `humans_of(agents, live)` (above) plus an id comparison, \
         answering whether a writer IS an agent or operates it through a live binding (the \
         authority rule for an agent-sourced asserts/authored edge). Identity data, not \
         tenant content.",
    ),
    (
        "derivation_scope.rs",
        "cache_admissible",
        "READ that answers, for BBA rows the caller already read, which may enter THEIR \
         claim's cached belief (ruling R-22, generalised): each row, its cited evidence, its \
         edge and the edge's source claim are compared with the row's own claim (public, or \
         the claim's owner group). It returns only a subset of the ids it was given, and the \
         audience is the CLAIM's readers, not a viewer's, so there is no viewer predicate to \
         splice; the viewer-scoped twin `viewer_derived` takes a `&Viewer` and splices.",
    ),
    (
        "derivation_scope.rs",
        "edge_factor_would_be_admissible",
        "READ of one boolean: whether a factor of the given edge, carrying the target claim's own \
         tenancy, could enter that claim's cached belief. `cache_admissible`'s rule (above) \
         asked before the row exists: the audience is the claim's readers, not a viewer's, so \
         there is no viewer predicate to splice, and no row content is returned.",
    ),
    (
        "admin_scope_enforcement.rs",
        "read",
        "READ of migration 128's admin-scope switch through its app-callable definer \
         `epigraph_admin_scopes_armed()`: one boolean of control state, the same for every \
         caller, read by the token endpoint BEFORE any principal exists. No tenancy to filter.",
    ),
    (
        "admin_scope_enforcement.rs",
        "record_would_strip",
        "WRITE through migration 128's app-callable definer \
         `epigraph_record_admin_scope_would_strip`: one `oauth.admin_scope_would_strip` \
         measurement event about an OAuth client, at mint time, before any principal exists. \
         The definer checks the client and its scopes itself (ADS03); not a corpus row.",
    ),
    // ── Batch W10 (migration 117): the administrative cascade's audit row.
    (
        "admin_cascade.rs",
        "open_edge_retract_sources",
        "READ of `security_events`: the claim ids the open `edge_retract` deferrals of one edge \
         recorded (the `open` set of the one `PENDING_CTE`), for the replay's re-derivation \
         (migration 120). Maintenance connection only; it returns ids from audit rows the \
         deferral definer wrote from the session's own BBA rows, no tenant content.",
    ),
    (
        "admin_cascade.rs",
        "pending_replays",
        "READ of `security_events` for the operator's replay of deferred administrative cascades \
         (migration 117). Runs on the maintenance connection only (an application session cannot \
         read other principals' audit rows); it returns audit rows, not tenant content, so there \
         is no viewer predicate to splice.",
    ),
    (
        "admin_cascade.rs",
        "pending_summary",
        "READ of `security_events`: counts and the oldest age over the same pending set as \
         `pending_replays` / `stuck_replays` (one `PENDING_CTE`), for the replay's read-only \
         `--report-only` staleness check (operator decision D9). Maintenance connection only; it \
         returns two counts and an age, no row and no tenant content.",
    ),
    (
        "admin_cascade.rs",
        "unwalked_widening_acts",
        "READ of `security_events`: the id and principal of each publicize or share act no \
         cascade has followed up, for the replay. Maintenance connection only, like \
         `pending_replays`; it returns audit rows' ids, no tenant content.",
    ),
    (
        "admin_cascade.rs",
        "widening_progress",
        "READ of `security_events`: how far the replay of one publicize or share act has come, as \
         its last pass recorded it. Maintenance connection only, like `pending_replays`; claim ids, \
         no tenant content.",
    ),
    (
        "admin_cascade.rs",
        "waiting_widening_acts",
        "READ of `security_events` and `pg_locks`: the publicize and share acts whose replay waits \
         for an open client transaction, and its server processes. Maintenance connection only, \
         like `pending_replays`; no tenant content.",
    ),
    (
        "admin_cascade.rs",
        "unfollowed_feeders_defined",
        "READ of `pg_proc` through `to_regprocedure`: whether migration 555's function is there. \
         No tenant table is read and no claim is named.",
    ),
    (
        "admin_cascade.rs",
        "open_writers",
        "READ of `pg_locks`: the ids of the open transactions that can have written a claim or a \
         BBA. No tenant table is read.",
    ),
    (
        "admin_cascade.rs",
        "still_open",
        "READ of `pg_locks`: which of the given transactions have not ended. No tenant table is \
         read.",
    ),
    (
        "admin_cascade.rs",
        "bound_lock_waits",
        "Sets `lock_timeout` for the caller's transaction, a `set_config` call. No table is read or \
         written, so there is no row to filter.",
    ),
    (
        "admin_cascade.rs",
        "reverted_plan",
        "READ of `security_events`: the id of the privatization plan one recorded revert batch \
         names. Maintenance connection only, like `pending_replays`; no tenant content.",
    ),
    (
        "admin_cascade.rs",
        "unchanged_while_held",
        "READ of `claims` and `privatization_audit`: which of the given claims, those of one \
         plan's revert or of an operator's reversal, have a cached belief folded before they were \
         moved. Maintenance connection only (the revert job, the replay and the operator CLI); it \
         returns ids the caller passed in.",
    ),
    (
        "admin_cascade.rs",
        "reverted_and_showing_their_cache",
        "READ of `claims` and `privatization_audit`: which of the given claims an earlier batch \
         of one plan's revert gave back and show their cached belief as `truth_value`. \
         Maintenance connection only (the revert job and the replay); it returns ids the caller \
         passed in.",
    ),
    (
        "admin_cascade.rs",
        "showing_their_cache",
        "READ of `claims`: which of the given claims show their cached belief as `truth_value`, \
         with that value. Maintenance connection only (the operator CLI and the replay); it \
         returns ids the caller passed in.",
    ),
    (
        "admin_cascade.rs",
        "is_operator_move",
        "READ of `security_events`: whether one row records a batch of an operator command, for \
         the replay of it. Maintenance connection only, like `pending_replays`; one boolean.",
    ),
    (
        "admin_cascade.rs",
        "widening_act",
        "READ of `security_events`: the claim ids one publicize or share act recorded, and when, \
         for the replay of that act; for a batch of a plan's revert, from `privatization_audit`; \
         for one of an operator command, from the progress row written with it. \
         Maintenance connection only, like `pending_replays`; no tenant content.",
    ),
    (
        "admin_cascade.rs",
        "record_plan_revert",
        "INSERT INTO `security_events` through `record`: that one batch of a plan's revert moved \
         claims, naming the plan and no claim. Maintenance connection only.",
    ),
    (
        "admin_cascade.rs",
        "record",
        "INSERT INTO `security_events` (append-only; 077's security_events_append admits a row \
         attributed to the session principal, or any row on the maintenance connection; 117 \
         refuses a `cascade.*` row from any other session). Reads nothing back: the id is \
         minted client-side.",
    ),
    (
        "admin_cascade.rs",
        "record_deferral",
        "Calls 117's `epigraph_record_cascade_deferral` definer on the CALLER's session: an \
         audit-row write whose control is the definer's own (attribution to the session \
         principal, the act must be the session's). Returns the new row's id, no tenant content.",
    ),
    (
        "admin_cascade.rs",
        "record_dedup_revert",
        "INSERT INTO `security_events` of a `cascade.dedup_revert_record` row with agent_id \
         NULL, on the maintenance connection only (117 refuses a `cascade.*` row from any other \
         session). Returns the new id, no tenant content.",
    ),
    (
        "admin_cascade.rs",
        "dedup_revert_record",
        "READ of `security_events` for the administrative un-mark, on the maintenance \
         connection: the revert record is agent-less, so `security_events_read` shows it to \
         privileged and admin sessions only; nothing reaches a caller (apply_unmark reports \
         counts).",
    ),
    (
        "admin_cascade.rs",
        "open_dedup_cascades",
        "READ of `security_events` (the replay's pending window) for the administrative \
         un-mark, on the maintenance connection; returns row ids it retires, never to a caller.",
    ),
    (
        "admin_cascade.rs",
        "retire_pending",
        "INSERT INTO `security_events` of a `cascade.retired` row copied from a pending cascade \
         row, on the maintenance connection only (117 refuses a `cascade.*` row from any other \
         session). Returns the new id, no tenant content.",
    ),
    (
        "admin_cascade.rs",
        "stuck_replays",
        "READ of `security_events` for the operator's replay, the complement of \
         `pending_replays` (the cascades held out after repeated failures). Maintenance \
         connection only; audit rows, not tenant content.",
    ),
    // ── Batch H-a: writes whose executor widened so a route or the theme
    // clusterer can put them in ONE transaction. Same argument as
    // `trace.rs::create` below: the control on a write is the table's
    // `WITH CHECK` against the connection's stamp, not an in-query predicate.
    // SQL unchanged in every one.
    (
        "behavioral_execution.rs",
        "create",
        "INSERT INTO `behavioral_executions`, whose row takes its workflow's tenancy at INSERT \
         and is admitted only for a session that reads that workflow (migration 240), so a \
         Viewer parameter would have nothing to add. Widened so HTTP report_outcome writes it \
         on the same transaction as the counters it records, all or nothing.",
    ),
    (
        "workflow.rs",
        "reporter_write_group",
        "SELECT public.epigraph_writer_group(): reads no table row of any tenant, only the \
         session principal's own default write group from its stamp (migration 114's rule), \
         which a report from a caller without workflow authority is owned by (migration 363); \
         a Viewer parameter would have nothing to filter.",
    ),
    (
        "behavioral_execution.rs",
        "create_reported",
        "INSERT INTO `behavioral_executions` of one hierarchical report step row with the \
         reporter's standing (migration 363): the database stamps the row with its workflow's \
         tenancy or the reporter's own write group and admits it only for a session that reads \
         that workflow, so a Viewer parameter would have nothing to add. Runs on the report's \
         stamped transaction, all or nothing.",
    ),
    (
        "behavioral_execution.rs",
        "insert",
        "The one INSERT INTO `behavioral_executions` behind `create` and `create_reported`; \
         the row's tenancy is stamped by the database at INSERT and its policy admits it only \
         for a session that reads the run's workflow (migrations 240 and 363), so a Viewer \
         parameter would have nothing to add.",
    ),
    (
        "claim_theme.rs",
        "create",
        "INSERT INTO `claim_themes` (no row security). Widened so a theme row commits only with \
         its assignment; separately on a pool, a refused assignment left the theme behind.",
    ),
    (
        "claim_theme.rs",
        "set_centroid",
        "UPDATE of `claim_themes` (no row security), in the same transaction as the theme row.",
    ),
    (
        "claim_theme.rs",
        "update_count",
        "UPDATE of `claim_themes` (no row security), in the same transaction as the theme row.",
    ),
    (
        "claim_theme.rs",
        "bulk_assign",
        "UPDATE claims SET theme_id. A WRITE governed by claims_tenancy's WITH CHECK against the \
         connection's stamp; widened so the assignment and the theme row commit together.",
    ),
    // ── THE THREE WRITES. Every other entry in this register is a READ with
    // nothing to filter; these are the first writes, and the argument is a
    // different one, so it is stated in full rather than borrowed.
    (
        "trace.rs",
        "create",
        "INSERT INTO `reasoning_traces`. A WRITE, which is what makes this entry different in          kind from every read above: the control on a write is not an in-query viewer predicate          but migration 077's `WITH CHECK (owner_group_id = ANY(epigraph_writable_groups()))`,          evaluated by PostgreSQL against the CONNECTION's session GUCs. A `&Viewer` parameter          here would be spent on nothing -- `Viewer::splice` has no marker to fill on an INSERT          with no FROM -- while `Viewer::splice_write` is PR-16's, not this change's. WHY THE          EXECUTOR MOVED: the only connection that can satisfy that `WITH CHECK` is one stamped          by `ScopedPool::begin_as`, which hands back a transaction; a `&PgPool` parameter made          this function unreachable from the one connection shape that works, which is why every          MCP `reasoning_traces` INSERT failed with `42501` once the deployed DSN moved to          `epigraph_app`. `rls_enforcement.rs::an_unstamped_app_connection_cannot_write_a_claim_derived_row`          is the pin on both halves (arm 1 refuses unstamped, arm 3 admits author-stamped).          SCOPE: the executor widened, the SQL is byte-identical and was not re-derived.",
    ),
    (
        "trace.rs",
        "create_with_reasoning_type",
        "INSERT INTO `reasoning_traces` -- the SAME statement as `trace.rs::create` above, which \
         is now a one-line delegate to it; the SQL text moved byte-identically. Same argument: a \
         WRITE governed by migration 077's WITH CHECK against the connection's stamped GUCs, not \
         an in-query viewer predicate. It differs only in letting the caller choose the \
         CHECK-validated `reasoning_type` and record `properties.submitted_methodology` \
         (backlog e207bb6d).",
    ),
    (
        "evidence.rs",
        "create",
        "INSERT INTO `evidence`. Same argument as `trace.rs::create` above -- a write, whose          authorization is the connection's stamped GUCs evaluated by the table's `WITH CHECK`,          not an in-query predicate -- and it moved for the same reason: the `evidence` INSERT          belongs in the SAME transaction as the claim it derives from, which a `&PgPool`          parameter cannot express. ONE DIFFERENCE WORTH RECORDING so nobody concludes this          widening was unnecessary: a deployment may carry an orphan PERMISSIVE          `evidence_privacy` policy, present in no migration of the 077 series, whose          unconditional USING is reused as its WITH CHECK -- which is the only reason an          UNSTAMPED evidence INSERT succeeds there, and is what made the 42501 look like a          `reasoning_traces`-only defect. That is an accident of a deployment, not a property of          the schema. SCOPE: executor only; the SQL is unchanged. LATER (migration 171, backlog          12b68201): the parameter is `sqlx::Acquire` rather than an executor, because the INSERT          and the same-tenancy de-duplication after it (`same_tenancy_duplicate`) are one unit, a          transaction on a pool or a savepoint in the caller's transaction; still no viewer, for          the same reason.",
    ),
    (
        "evidence.rs",
        "create_with_source_url",
        "INSERT INTO `evidence`: the body of `evidence.rs::create` above, moved verbatim (the `query!` text is unchanged; only the `source_url` bind is now a parameter) so a caller can store a URL the evidence type has no slot for (MCP `empirical`, backlog 43ab8c73) and the combine step can key same-source re-observations on it (backlog 4c42c0bf). `create` delegates to it. Same argument as `create`: a write authorized by the table's `WITH CHECK` on the stamped connection, not an in-query predicate.",
    ),
    (
        "evidence.rs",
        "create_for_owner",
        "INSERT INTO `evidence` under a group the caller names (migration 554): the same insert as `create_with_source_url`, through the private `insert_with_edge`. A write; whether the session may store evidence for that group on that claim is decided by the trigger and the table's `WITH CHECK` on the stamped connection, so there is no viewer to take. Its one read is the owner of the row it has just written.",
    ),
    (
        "evidence.rs",
        "insert_with_edge",
        "The private body of `create_with_source_url` and `create_for_owner`: the INSERT INTO `evidence`, its owner read back when one was named, the same-tenancy de-duplication and the claim edge. Same argument as `create_with_source_url`.",
    ),
    // Backlog c7b9d39f / 74c48eb9: the edge reads that report `retired` judge
    // `valid_to` on the database clock, as `EDGE_IN_FORCE` does.
    (
        "edge.rs",
        "db_now",
        "ONE statement, `SELECT now()`: it reads NO table, so there is no tenancy to filter. It \
         returns the database clock so `get_neighborhood` and `patch_edge` judge an edge's \
         `valid_to` against the same clock `EDGE_IN_FORCE` and the BBA withdrawal compare it \
         with, on the read connection or the patch's own transaction.",
    ),
    (
        "edge.rs",
        "link_sources_not_written",
        "READ, `claims`, of public rows only, keyed on the caller's own ids: it answers which of \
         them belong to a group the SESSION does not write (migration 482, `LNK01`), the question \
         the edges guard asks, so a viewer's readable groups would be the wrong set. Its caller, \
         `decompose_claims`, passes the connection its writes are stamped on.",
    ),
    (
        "edge.rs",
        "create",
        "INSERT INTO `edges`. Same write-side argument as the two above. It moved because a          verb-edge (`AUTHORED`, `DERIVED_FROM`, `HAS_TRACE`) is emitted ABOUT a row the same          submission just wrote: once that row's INSERT lives in a transaction, an edge emitted          on a different connection points at a row no other session can see yet. NOTE FOR A          CALLER PASSING A TRANSACTION, which the function's own doc also carries: a failed          statement aborts the whole PostgreSQL transaction, so `let _ = create(...)` does NOT          preserve best-effort semantics there -- it defers the failure to COMMIT as          `current transaction is aborted` with the cause gone.          `epigraph-mcp/src/claim_helper.rs::emit_verb_edge_best_effort` wraps it in a SAVEPOINT          for exactly that reason. SCOPE: executor only; the SQL is unchanged.",
    ),
    (
        "community.rs",
        "add_member",
        "ONE statement, `SELECT public.epigraph_community_add_member($1, $2, $3)` (migration \
         106, batch F; re-stated by 159). A WRITE, and its authorization is neither an in-query viewer predicate \
         nor the caller's `WITH CHECK`: the SECURITY DEFINER function takes the actor from the \
         CONNECTION's stamped `epigraph_principal_id()` (a differing `acting_agent` is DENIED \
         unless the session is `epigraph_bypass()`), locks the group's roster and `groups` row, \
         and decides under the lock. A `&Viewer` here would be spent on nothing -- there is no \
         FROM to splice -- and the executor is generic precisely so the API route can pass the \
         transaction `ScopedPool::begin_as` stamped from its viewer, which is what the function \
         reads the actor from. Pinned as `epigraph_app` by \
         `community_membership_integrity.rs`.",
    ),
    (
        "community.rs",
        "remove_member",
        "ONE statement: `epigraph_community_remove_member` (migration 106) in a CTE, plus the \
         `community_members` DELETE, run as the CALLER only when the function answered \
         'applied' (the definer's owner holds no DELETE, per 070). Same argument as `add_member` \
         above: the actor comes from the connection's stamped principal, the rule (owner leaves, \
         live admin evicts, never the last admin) runs under the roster lock inside the definer, \
         and `community_members` carries no RLS and no tenancy columns to filter. Pinned as \
         `epigraph_app` by `community_membership_integrity.rs`.",
    ),
    (
        "recall_event.rs",
        "log",
        "ONE INSERT INTO `recall_events` with an explicit `(visibility, owner_group_id)` \
         declaration; a WRITE with no FROM for a viewer splice. Generic since batch F so the MCP \
         recall surfaces can write it on the transaction `ScopedPool::begin_as` stamped from the \
         request principal (`tools/recall.rs::write_recall_audit`): `recall_events_tenancy`'s \
         WITH CHECK admits an `epigraph_app` insert only when `agent_id = \
         epigraph_principal_id()`, so on the unstamped pool every audit row was refused. The \
         engine's agent-less library path still passes its pool. Pinned by \
         `epigraph-mcp/tests/recall_audit_wiring.rs::the_audit_row_is_not_written_on_the_unstamped_pool`.",
    ),
    (
        "cluster_run.rs",
        "latest",
        "Reads `graph_cluster_runs` for the newest completed run; the statement's FROM is that \
         table alone and it joins nothing. The row is `(run_id, completed_at, degraded)` -- an \
         operational record of when the clusterer last finished, with no claim content and no \
         claim id. `graph_cluster_runs` is NOT in migration 062's tier_a array, so it has neither \
         a `visibility` nor an `owner_group_id` column for a predicate to name, and \
         `routes/graph_neighborhood.rs::expand` records that measured at migration head 92 it \
         carries no row-level security either. The tenancy decision belongs to the membership \
         tables this run id is then used against -- `claim_cluster_membership` and \
         `claim_neighborhood_membership`, both of which ARE in tier_a -- and \
         `ClusterRunRepository::claim_placement`, the caller that matters, takes a `&Viewer` and \
         splices it onto both of them plus the `claims` existence probe. SCOPE: the Explorer \
         branch widened the executor from `&PgPool` so the three `expand` handlers can pass their \
         viewer-stamped connection and keep one connection per request. Backlog 523dcb4f later \
         added `WHERE algo = 'louvain'`, a filter on the same single table that joins nothing \
         new.",
    ),
    (
        "method.rs",
        "get",
        "Reads `methods` by primary key, and the statement's FROM is `methods` alone -- it joins \
         nothing. `methods` is global reference data: measured at migration head 91 it has \
         neither a `visibility` nor an `owner_group_id` column, and row-level security is off on \
         it (`pg_class.relrowsecurity` and `relforcerowsecurity` are both false, against `claims` \
         which is true/true). This SITE therefore has no predicate to add to the table it reads, \
         and no RLS policy for a session GUC to select. SCOPE, stated so this entry is not read \
         as blessing more than it measured: PR-29 widened the executor only. The SQL is \
         unchanged, the projected row shape is unchanged, and neither was re-derived here.",
    ),
    (
        "claim_theme.rs",
        "find_similar_themes_at_dim",
        "Reads `claim_themes` centroids to rank themes by vector similarity. `claim_themes` is \
         derived corpus-level clustering output with the same posture as `methods`: measured at \
         migration head 91 it carries neither a `visibility` nor an `owner_group_id` column, and \
         row-level security is off on it (`relrowsecurity` and `relforcerowsecurity` both false). \
         The claim-level read that follows theme selection is \
         `ClaimThemeRepository::claims_in_themes_at_dim_since`, which DOES take a `&Viewer` and \
         splices it. PR-29 widened the executor only; the SQL is unchanged.",
    ),
    (
        "agent.rs",
        "get_by_id",
        "Reads `agents` by primary key; the statement's FROM is `agents` alone and it joins \
         nothing. THIS ENTRY'S ARGUMENT DIFFERS FROM THE TWO ABOVE AND IS STATED AS IT ACTUALLY \
         IS: `methods` and `claim_themes` carry no RLS at all, whereas `agents` DOES \
         (`relrowsecurity` is true) -- its SELECT policy simply does not narrow anything. \
         `migrations/077_rls_policies.sql` section 9 creates `agents_identity ON public.agents \
         FOR SELECT TO PUBLIC USING (true)` and gives the reason in the migration: \
         `agents.id`/`display_name`/`public_key` `must render authorship on public claims, so \
         the ROW is universally readable and PostgreSQL has no column-level RLS to narrow it`. \
         That migration names `AgentRepository::get_by_id` EXPLICITLY among the functions which \
         `take no Viewer and return the full row`, and points at the compensating projection -- \
         `profile_visibility` gating `properties`/`orcid`/`ror_id` -- implemented in \
         `agent.rs::get_public_profile` (since the human-identity change, migration 309's \
         `epigraph_agent_disclosure`, the one rule every identity reader calls; \
         `agent_name_disclosure_lint.rs` reviews this fetcher's callers). The residual that leaves is already on record \
         as `D-PR17-agent-projection-enforced-at-one-call-site`; this entry does not discharge \
         it and does not re-derive it. SCOPE: conversion shard 5 widened the executor ONLY, so \
         that the five `routes/political.rs` handlers calling this beside a viewer-spliced \
         `PoliticalRepository` read can run both statements on ONE stamped connection. The SQL, \
         its binds and the projected row shape are unchanged and were not re-derived here. \
         REACH IS WIDER THAN MOTIVATION: those five are why the signature moved, not the whole \
         caller set. EIGHT other production call sites across six files -- `routes/agents.rs` \
         (2), `routes/crud.rs` (2), and one each in `routes/claims.rs`, `routes/submit.rs`, \
         `routes/webhooks.rs::agent_principal_exists` and \
         `epigraph-engine/src/export/prov.rs` -- were not touched and still pass `&PgPool`, \
         which satisfies `E: PgExecutor<'e>`. That count was TEN with `routes/agents.rs` at four \
         when shard 5 wrote this entry; conversion shard 6 moved two of those four \
         (`get_agent_reputation` and `agent_claims`) onto a stamped connection, and the number \
         is re-measured here rather than left to read as still current. Stated for the same \
         reason the SQL/executor split above is stated: so a reader does not mistake the \
         motivation for the inventory.",
    ),
    (
        "experiment.rs",
        "start",
        "Writes `status` and `started_at` on one `experiments` row by id, only while it is \
         `designed` or `running`. As `update_status` below: since migration 426 the row carries \
         its hypothesis's tenancy under FORCEd row security, and the UPDATE is admitted only for \
         a session that writes the row's owner group. `epigraph_engine::hypothesis_loop::start_experiment` \
         runs it on the caller's transaction, after the API's gate on the hypothesis.",
    ),
    // Both `ExperimentRepository::update_status` and
    // `ExperimentResultRepository::update_status` (one row: the lint keys on
    // file and name).
    (
        "experiment.rs",
        "update_status",
        "Writes `status` (and the experiment's start/completion times) on one `experiments` or \
         `experiment_results` row by id. Since migration 426 (backlog 75d6dd3c) each row \
         carries its parent's tenancy under FORCEd row security, and the UPDATE is admitted \
         only for a session that writes the row's owner group, so a `&Viewer` would add nothing \
         the policy does not already apply; the API's callers gate on the hypothesis first. \
         Widened from `&PgPool` so `epigraph_engine::hypothesis_loop::analyze` marks the result and the \
         experiment complete on the transaction that files the analysis and its BBA \
         (backlog 2e64b8a2). The SQL is unchanged; every `&PgPool` caller is unchanged.",
    ),
    (
        "experiment.rs",
        "get_for_hypothesis",
        "Reads `experiments` by `hypothesis_id`, and the statement's FROM is `experiments` alone \
         -- it joins nothing. Measured at migration head 92, `experiments` carried neither a \
         `visibility` nor an `owner_group_id` column and no row security, so this site had no \
         column to attach a predicate to. Since migration 426 (backlog 75d6dd3c) each row \
         carries its hypothesis's tenancy under FORCEd row security, so the session stamp's \
         policy filters the read and a `&Viewer` would repeat it. THE VISIBLE ROW SET WAS \
         UNCHANGED BY THE CONVERSION, which is the honest statement: its caller `hypothesis_loop::hypothesis_status` reads this beside four \
         tenancy-carrying reads, and the reason it now shares their connection is that the \
         handler's answer should be assembled under ONE tenancy stamp, not that this read was \
         leaking. SCOPE: \
         conversion shard 6 widened the executor only. The SQL, its single bind and the \
         projected row shape are unchanged and were not re-derived here. REACH IS WIDER THAN \
         MOTIVATION: the `method_search`, `experiment` and `protocol_gen` binaries in \
         `epigraph-cli` read on a connection stamped with the agent they run as, and \
         `epigraph-api/src/routes/experiment_loop.rs` reads through it too.",
    ),
    (
        "method.rs",
        "get_methods_for_capability",
        "Reads `methods` JOINed to `method_capabilities`, and BOTH relations in that FROM are \
         global reference data with no tenancy: measured at migration head 92 neither carries a \
         `visibility` or an `owner_group_id` column, and row-level security is off on both \
         (`relrowsecurity` and `relforcerowsecurity` false on each). That is the same argument \
         `method.rs::get` above makes for the same table, EXTENDED TO THE JOIN PARTNER rather \
         than inherited from the file name -- a one-table claim would not have covered the \
         second relation, and a join to a FORCEd table would have made this site filterable \
         after all. SCOPE: conversion shard 6 widened the executor only, so that \
         `routes/experiments.rs::method_gap_analysis` can interleave this with the two \
         viewer-spliced `MethodRepository` reads it issues per method on ONE stamped connection. \
         The SQL, its bind and the projected row shape are unchanged. It has exactly one caller, \
         that handler, so reach and motivation coincide here -- unlike the `agent.rs` entry \
         above, where they do not. Backlog 97381982 later changed the SQL, not its FROM: the \
         pattern is a literal substring (ILIKE metacharacters escaped) and the statement takes a \
         LIMIT, so the argument above about the two relations is untouched.",
    ),
    (
        "workflow.rs",
        "search_hierarchical_by_text",
        "Reads the `workflows` table by ILIKE over `canonical_name`/`goal`; the statement's \
         FROM is `workflows` alone. `workflows` is the HIERARCHICAL root table, a different \
         relation from the `claims` rows labelled `workflow` that `list`/`find_by_embedding` \
         read and splice a viewer into. Since migration 183 (ruling R-74) the row carries its \
         plan's tenancy under FORCEd row security, and every production caller runs this on the \
         CALLER's viewer-stamped read (REST `find_workflow_hierarchical`, MCP \
         `find_workflow_hierarchical` and `find_workflow` when the server has a tenancy-aware \
         pool), so the policy \
         returns exactly the rows the caller may read; an in-query predicate would restate it. \
         A development server without a tenancy-aware pool reads its plain pool, where the \
         policy admits public rows only.",
    ),
    (
        "workflow.rs",
        "list_hierarchical_lineage_heads",
        "Enumerates `workflows` lineage heads with no text filter (backlog 039ef40a); the \
         statement's FROM is `workflows` alone, the same relation and posture as \
         `search_hierarchical_by_text`: the row carries its plan's tenancy under FORCEd row \
         security, and its one production caller (MCP `list_workflows`) runs it on the CALLER's \
         viewer-stamped read, so the policy returns exactly the rows the caller may read, the \
         head pick and the per-lineage generation count included.",
    ),
    (
        "workflow.rs",
        "find_hierarchical_by_embedding",
        "Cosine-similarity search over `workflows.goal_embedding`; the statement's FROM is \
         `workflows` alone (cross-joined to a one-row `q` CTE holding the query vector). Same \
         relation and posture as `search_hierarchical_by_text`, restated because these are two \
         statements: since migration 183 the row carries its plan's tenancy under FORCEd row \
         security, and both production callers run this on the caller's viewer-stamped read, so \
         the policy returns exactly the rows the caller may read. It is the embedding-ranked \
         sibling of the ILIKE path and falls back to it, so the two agree about what they may \
         return.",
    ),
    (
        "behavioral_execution.rs",
        "behavioral_affinity_hierarchical",
        "U033: scores hierarchical outcome reports. FROM `behavioral_executions` JOIN `workflows` \
         and nothing else -- no `claims`, no `edges`. `behavioral_executions` is not \
         claim-derived and has no `owner_group_id`; since migration 183 (ruling R-74) the joined \
         `workflows` row carries its plan's tenancy under FORCEd row security, and the \
         production caller (MCP `find_workflow`) runs this on the CALLER's viewer-stamped read, \
         so the join keeps exactly the rows the caller may read. It projects only \
         `(workflows.id, float8, bigint)` -- no content column. The flat (claim-rooted) twin, \
         `behavioral_affinity_lineage`, keeps its Viewer and its markers; this is a separate fn \
         precisely so the claim arm is unchanged.",
    ),
    (
        "behavioral_execution.rs",
        "rolling_success_rate",
        "Aggregates `AVG(success::int)` over the newest `window` rows of `behavioral_executions` \
         for one workflow. The statement's FROM is `behavioral_executions` alone, and what it \
         projects is a single `float8` SCALAR -- there is no row to withhold and no content \
         column in the result at all. Measured at migration head 92 the relation carries neither \
         a `visibility` nor an `owner_group_id` column, and row-level security is off on it \
         (`relrowsecurity` and `relforcerowsecurity` both false). THE SCOPE LIMIT, STATED: what \
         this relation's posture leaves open is the `F-aggregate-existence-oracles` class, filed \
         against other handlers with an owner that is not this shard, and widening an executor \
         neither creates nor closes it. SCOPE: conversion shard 7 widened the \
         executor only so that `routes/workflows.rs::search_workflows` can run this beside the \
         viewer-spliced `find_by_embedding`/`find_by_text`/`find_lineage_root` reads on ONE \
         stamped connection. The SQL, its two binds and the scalar result type are unchanged. \
         REACH IS WIDER THAN MOTIVATION: one other production call site -- \
         `epigraph-mcp/src/tools/workflows.rs` -- still passes `&PgPool` and was not edited.",
    ),
    (
        "entity.rs",
        "get",
        "Reads `entities` by primary key; the statement's FROM is `entities` alone and it joins \
         nothing. `entities` is the RDF entity dictionary -- canonical names and type tags, with \
         the tenancy-bearing assertions held one level out in `triples`. Measured at migration \
         head 92 it carries neither a `visibility` nor an `owner_group_id` column, and row-level \
         security is off on it (`relrowsecurity` and `relforcerowsecurity` both false), against \
         `triples` in the very next statement of the same handler, which is true/true with a \
         narrowing policy AND is viewer-spliced. So this site has no column to attach a predicate \
         to and no policy for a session GUC to select. SCOPE: conversion shard 7 widened the \
         executor only, so that `routes/entities.rs::entity_neighborhood` can resolve the \
         canonical entity and read its triples under ONE tenancy stamp. The SQL, its single bind \
         and the projected row shape are unchanged and were not re-derived here. REACH IS WIDER \
         THAN MOTIVATION: one other production call site -- `epigraph-mcp/src/tools/rdf.rs` -- \
         still passes `&PgPool`, which satisfies `E: PgExecutor<'e>`, and was not edited.",
    ),
    (
        "entity_type.rs",
        "resolve_row",
        "The `to_regclass` probe that folds `table_present` into a registry row (private). \
         Reads the catalog, not a tenant table. Executor-generic since batch W12b so \
         `get_by_name_conn` can run it on the caller's connection; the `&PgPool` callers \
         (`get_by_name`, `list_all`) are unchanged.",
    ),
    (
        "entity.rs",
        "find_by_name_and_type",
        "Resolves a caller-supplied `(canonical_name, type_top)` pair to an entity id, \
         case-insensitively and restricted to `is_canonical = true`. Same relation and same \
         measured posture as `entity.rs::get` above -- at migration head 92 `entities` carries \
         neither a `visibility` nor an `owner_group_id` column and has row-level security off \
         (`relrowsecurity` and `relforcerowsecurity` both false) -- restated rather than \
         inherited, because this is a NAME-KEYED resolution rather than a primary-key fetch and \
         the two are not the same statement. Its caller \
         `routes/entities.rs::query_triples` returns an EMPTY list rather than an error when the \
         name does not resolve, which is documented on that handler, and the assertions it then \
         reads are viewer-spliced over `triples`, which IS rls/force with a narrowing policy at \
         head 92. SCOPE: conversion \
         shard 7 widened the executor only. The SQL, its two binds and the projected row shape \
         are unchanged. REACH IS WIDER THAN MOTIVATION: three other production call sites, all \
         in `epigraph-mcp/src/tools/rdf.rs`, still pass `&PgPool` and were not edited.",
    ),
    (
        "entity.rs",
        "upsert",
        "WRITE of one `entities` row (insert, or merge on the canonical `(lower(name), type_top)` \
         pair). `entities` is the instance-wide RDF dictionary: no `visibility` / \
         `owner_group_id` column and row security off, the posture `entity.rs::get` records above, \
         so there is no predicate to splice and no policy to select. Widened from `&PgPool` so \
         `routes/entities.rs::create_entity` writes on the caller's STAMPED transaction (backlog \
         850dcc61), which refuses an elevated read-only token; the SQL is unchanged and the \
         engine tests' `&PgPool` callers still satisfy the bound.",
    ),
    // ── FIVE MORE WRITES, from the conversion of the MCP tools PR #494 left
    // unconverted. Same argument as the three writes at the top of this
    // register — the control on a write is migration 077's `WITH CHECK`
    // evaluated against the CONNECTION's session GUCs, not an in-query viewer
    // predicate — so each entry below states only what is specific to it.
    (
        "challenge.rs",
        "create",
        "INSERT INTO `challenges`. A WRITE, so its control is migration 077's \
         `WITH CHECK (owner_group_id = ANY(epigraph_writable_groups()))` evaluated against the \
         connection's session GUCs, and a `&Viewer` here would be spent on nothing: the \
         statement is an INSERT with no FROM, so `Viewer::splice` has no marker to fill. WHY THE \
         EXECUTOR MOVED: `challenges` carries NO orphan `*_privacy` policy, so unlike `claims` / \
         `evidence` / `edges` it is refused with `42501` on an unstamped session in PRODUCTION as \
         well as on a clean migrate — MEASURED with the real binary as `epigraph_app` on both \
         schema configurations, `challenge_claim` returning `new row violates row-level security \
         policy for table \"challenges\"` and writing nothing. The only connection that can \
         satisfy that check comes from `ScopedPool::begin_as`, which hands back a transaction. \
         WHOSE group: the row is claim-derived, so 074's `epigraph_derived_require_tenancy` fills \
         its tenancy from the CHALLENGED CLAIM for an insider; since migration 168 (ruling R-CH1) \
         an outsider's challenge on a PUBLIC claim is owned by the challenger's own write group \
         (114's attach rule), and `tool_write_tables_require_a_stamp.rs` / \
         `challenge_ownership.rs` pin both. SCOPE: the executor widened, the SQL is \
         byte-identical and was not re-derived.",
    ),
    (
        "challenge.rs",
        "resolve_as_claim_owner",
        "`SELECT public.epigraph_resolve_challenge(..)` (migration 168 section 7, ruling R-3). A \
         WRITE of four resolution columns of one `challenges` row, through a maintenance-owned \
         definer, and it returns nothing, so a `&Viewer` would be spent on nothing: there is no \
         FROM and no marker to fill. The read control is inside the definer, from the same \
         session GUCs a Viewer is stamped from: the challenge's CLAIM must be public or in \
         `epigraph_session_groups()` (else 'challenge not found', the same text as a random id), \
         and the claim's owner must be in `epigraph_writable_groups()`. It needs the stamped \
         transaction of `ScopedPool::begin_as` (an unstamped session has no principal and is \
         refused CR01). Pinned by `challenge_ownership.rs` and `elevated_arms.rs`.",
    ),
    (
        "frame.rs",
        "assign_claim",
        "INSERT INTO `claim_frames` (ON CONFLICT DO UPDATE). A write with the same control as the \
         entries above, and the same absence of an orphan `*_privacy` policy to fall back on: \
         `submit_ds_evidence` was MEASURED returning `new row violates row-level security policy \
         for table \"claim_frames\"` on BOTH schema configurations, which is why `claim_frames` \
         stayed empty in production. The executor moved so this assignment and the BBA that gives \
         it meaning can share ONE stamped transaction — a frame membership with no mass function \
         moves no belief, and a BBA whose claim is not assigned to the frame is unreachable from \
         `recompute_claim_belief_on_frame`'s enumeration. Tenancy is inherited from the parent \
         claim by 074/070, exactly as for `challenge.rs::create`. SCOPE: executor only; the SQL \
         is unchanged.",
    ),
    (
        "mass_function.rs",
        "store_with_perspective",
        "INSERT INTO `mass_functions` (ON CONFLICT on `(claim_id, frame_id, source_agent_id, \
         perspective_id, slot_kind, slot_id)` DO UPDATE, through `store_keyed`). Same write-side \
         control as the entries above. This is the \
         table whose EMPTINESS was the original symptom: its last successful production write was \
         2026-09-22 and it stayed 0 through every e2e run, so every `supports` / `refutes` edge \
         created since the deployed DSN moved to `epigraph_app` moved NO belief mass. The \
         executor moved so it can join `frame.rs::assign_claim` in one author-stamped \
         transaction. The ON CONFLICT is also what makes a caller's RETRY safe after a failure \
         further down its own pipeline — the same BBA is re-stored rather than combined twice — \
         which is why this half was convertible ahead of the pool-bound DS recompute it feeds. \
         SCOPE: executor only; the SQL is unchanged.",
    ),
    (
        "mass_function.rs",
        "store_keyed",
        "The one INSERT INTO `mass_functions` `store_with_perspective`, `store_in_slot` and \
         `store_for_evidence` share (migration 267): the same upsert, keyed on a perspective or \
         on a slot. Same write-side control as `store_with_perspective` above; no FROM for a \
         viewer splice.",
    ),
    (
        "mass_function.rs",
        "store_in_slot",
        "`store_with_perspective` for an edge, evidence or assessment BBA keyed on its slot \
         (migration 267, backlog 1777638e): runs no SQL of its own, it delegates to \
         `store_keyed`. Same write-side control; generic so the edge factor and the assess slot \
         upsert ride their callers' stamped transactions.",
    ),
    (
        "mass_function.rs",
        "store_for_evidence",
        "`store_in_slot` on the evidence row's slot when one is named, the agent's unscoped key \
         otherwise (the DS evidence auto-wire, C-1). Runs no SQL of its own; same write-side \
         control.",
    ),
    (
        "scoped_belief.rs",
        "delete_folds_of_claim",
        "DELETE of one claim's stored `ds_combined_beliefs` folds, returning a count. Its control \
         is the table's FORCE'd RLS (077 tenancy, 115 owner-scoped DELETE, 126 elevated refusal) \
         against the connection's GUCs. The one caller is the replay of a widening act, on the \
         maintenance connection. Pinned by `epigraph-mcp/tests/\
         claim_visibility_cascade_app_role.rs`.",
    ),
    (
        "scoped_belief.rs",
        "delete_fold",
        "DELETE of one `(frame, claim, scope)` fold in `ds_combined_beliefs`, never an override. \
         Its control is the table's FORCE'd RLS, as for `delete_folds_of_claim`. The one caller \
         is `submit_evidence`'s step 17, on its stamped transaction under the claim's lock.",
    ),
    (
        "divergence.rs",
        "delete_for_claim",
        "DELETE of one claim's `ds_bayesian_divergence` records, returning a count. The control \
         and the one caller are those of `scoped_belief.rs::delete_folds_of_claim`.",
    ),
    (
        "scoped_belief.rs",
        "upsert",
        "INSERT INTO `ds_combined_beliefs` (ON CONFLICT on `(frame_id, claim_id, scope_type, \
         scope_id)` DO UPDATE); a WRITE with no FROM for a viewer splice. Its control is the \
         table's FORCE'd RLS (079) against the connection's GUCs, tenancy inherited from the \
         claim. Generic since U024 so REST `submit_evidence` can write its global scoped belief \
         on the handler's `write_as` transaction: on the unstamped raw pool FORCE refused it \
         without an error. Pinned by `epigraph-api/tests/frames_evidence_app_role.rs::\
         the_owners_global_scoped_belief_lands_when_the_raw_pool_is_the_app_role`. The other \
         callers still pass their pool. SCOPE: executor only; the SQL is unchanged.",
    ),
    (
        "divergence.rs",
        "store",
        "INSERT INTO `ds_bayesian_divergence` ... RETURNING id; a WRITE with no FROM for a \
         viewer splice. Its control is the table's FORCE'd RLS (079) against the connection's \
         GUCs, tenancy inherited from the claim (070's inheritor list, 114's writer-owned arm). \
         Generic so REST `submit_evidence` can write its divergence record on a `write_as` \
         transaction: on the unstamped raw pool FORCE refused it without an error. Pinned by \
         `epigraph-api/tests/frames_evidence_armed.rs`. SCOPE: executor only; the \
         SQL is unchanged.",
    ),
    (
        "mass_function.rs",
        "copy_to_frame",
        "Runs no SQL of its own: it re-stores an already-read `MassFunctionRow` onto another \
         frame through `store_with_perspective` (the entry above), an INSERT INTO \
         `mass_functions` whose write-side control is that table's `WITH CHECK` against the \
         connection's GUCs. There is nothing to filter: the caller (hypothesis promotion) read \
         the source row through `get_for_claim_frame` with its own viewer. Generic executor so \
         the promotion's transaction can hold the copy and its `claim_frames` insert together.",
    ),
    // Backlog 2dbf45f2: each was a `&PgPool` fn (`sqlx::query!`) beside a
    // `_conn` twin repeating its UPDATE with runtime `Row::get`; the pair is
    // now this one generic fn, and the `_conn` form (CONN_WITHOUT_VIEWER) wraps it.
    (
        "claim.rs",
        "update_trace_id",
        "UPDATE `claims` SET `trace_id` by primary key, RETURNING the row. A write; the \
         control depends on the connection. The update_trace_id_conn wrapper's non-test \
         callers pass the stamped transaction that created or fetched the claim, so there it \
         is claims_tenancy's WITH CHECK against that connection's GUCs, as for \
         update_labels_conn. The one non-test raw-pool caller, \
         routes/conventions.rs::learn_convention, is NOT under a stamped WITH CHECK: it \
         attaches the trace to the convention claim the same request has just created as the \
         SYSTEM agent on the raw pool (viewer_spend_lint's learn_convention row), so its \
         control is that the id is a row the handler itself wrote. A new \
         raw-pool caller needs its own gate. A `&Viewer` would be spendable only through \
         splice_write, which is not this change's. SCOPE: executor only; the SQL is \
         unchanged.",
    ),
    (
        "claim.rs",
        "update_truth_value",
        "UPDATE `claims` SET `truth_value` by primary key, RETURNING the row. A write; the \
         control depends on the connection. The update_truth_value_conn wrapper's non-test \
         callers pass their stamped transaction, so there it is claims_tenancy's WITH CHECK \
         against that connection's GUCs, as for update_labels_conn. \
         routes/conventions.rs::forget_convention calls it once, on its stamped transaction, \
         only for a writer of the convention's owner group (backlog d7368e01), so no non-test \
         caller passes the raw pool. A new \
         raw-pool caller needs its own gate. A `&Viewer` would be spendable only through \
         splice_write, which is not this change's. SCOPE: executor only; the SQL is \
         unchanged.",
    ),
    (
        "claim.rs",
        "deprecate_claim",
        "UPDATE `claims` SET `is_current = false`, `truth_value = 0.05`, `embedding = NULL`. A \
         write, so the control is `claims_tenancy`'s `WITH CHECK` against the connection's GUCs; \
         a `&Viewer` would be spendable only through `splice_write`, which is PR-16's marker and \
         not this change's, and the UPDATE is by primary key, after a lock of the same row in one \
         transaction (hence `sqlx::Acquire`). WHY THE EXECUTOR MOVED: \
         `deprecate_workflow` calls this once per node while CASCADING over a variant tree, so a \
         refusal partway through left a HALF-DEPRECATED hierarchy — some variants flipped, some \
         still current, and `find_workflow_hierarchical` returning the ones that were missed. One \
         transaction for the whole cascade is what removes that state, and a `&PgPool` parameter \
         cannot express it. SCOPE: executor only; the SQL is unchanged.",
    ),
    (
        "workflow.rs",
        "retire_if_live",
        "UPDATE `workflows` SET `retired_at` by primary key where it is NULL, so \
         `rows_affected` means the state changed (migration 364, backlog 99f6dd92), for \
         `deprecate_workflow`'s cascade from the flat claim onto the hierarchical row and its \
         hierarchical path (one deprecation, one transaction). Since migration 183 \
         `workflows` carries its plan's tenancy and row security, so the stamp of the \
         connection it runs on bounds what it sees: REST and MCP run it on the caller's stamped \
         transaction after their authority check (`require_workflow_authority` over the same \
         row on the hierarchical path), so it updates only a row the caller reads; there is no \
         read for a viewer to filter.",
    ),
    (
        "workflow.rs",
        "retired_at_of",
        "READ of `workflows` only: one `retired_at` scalar by primary key, asked by \
         `deprecate_workflow` (REST and MCP) after a `retire_if_live` that changed 0 rows, to \
         tell an already-retired row from a write migration 237's owner-scoped UPDATE policy \
         filtered out. It runs on the same caller-stamped transaction as that write, so 183's \
         `workflows_read` row security bounds it exactly as it bounds `retire_if_live`: a hidden \
         row reads `None`, the same answer as a missing one (MCP answers it as not-found). A \
         viewer predicate would restate the policy; no content leaves.",
    ),
    // ── Unit E (R3 release gate). Every entry below was a viewer-less `&PgPool`
    // function before this branch; ONLY its executor widened, so the ingest
    // executor's plan walk and the DS belief chain can run on ONE stamped
    // transaction. The SQL of each is unchanged. Writes rest on the
    // `trace.rs::create` argument above (the control is the stamped
    // connection's `WITH CHECK`); reads say what they read.
    (
        "agent.rs",
        "get_public_profile",
        "READ of one `agents` row's Tier-B projection: untenanted (077 `agents_identity` USING \
         (true)); the name and every detail leave the database only through migration 309's \
         `epigraph_agent_disclosure`, which decides on the STAMPED session the executor carries \
         (a definer that applies its own audience). An unstamped call reads as the outsider.",
    ),
    (
        "agent.rs",
        "get_by_public_key",
        "READ of `agents` by public key. `agents` is not tenant-partitioned — authorship must \
         render on a public claim, so its read policy admits every row — and the lookup is the \
         get half of an ingest's get-or-create, which must find the row whoever asks. Widened \
         so the lookup rides the same transaction as the create it guards.",
    ),
    (
        "agent.rs",
        "list",
        "READ of an `agents` page. Since migration 405 row security on the executor's stamp is \
         the filter (`agents_identity`: every unscoped agent, a group author node to its \
         group's members); `list_agents` passes the caller's stamped read. Widened from \
         `&PgPool` for that (backlog 34864fb5).",
    ),
    (
        "agent.rs",
        "list_by_label",
        "READ of an `agents` page by label. As `list`: row security on the executor's stamp \
         (405's `agents_identity`) filters it; `list_agents` passes the caller's stamped read.",
    ),
    (
        "agent.rs",
        "count",
        "READ of the `agents` count. As `list`: row security on the executor's stamp (405's \
         `agents_identity`) filters it; `list_agents` passes the caller's stamped read.",
    ),
    (
        "agent.rs",
        "count_by_label",
        "READ of the `agents` count by label. As `list`: row security on the executor's stamp \
         (405's `agents_identity`) filters it; `list_agents` passes the caller's stamped read.",
    ),
    (
        "edge.rs",
        "owned_by_session",
        "READ of one `edges` row by primary key, returning only whether its owner or co-owner \
         is in the SESSION's writable set (migration 120's `owned_by_caller`). A writable group \
         is always a readable one, so it answers true only for an edge this session can \
         already see, and false says nothing about an edge it cannot.",
    ),
    (
        "edge.rs",
        "session_writer_group",
        "Reads NO table row of its own: `SELECT public.epigraph_writer_group()` (migration \
         114), which returns the SESSION's own writer group (its operator's or its own \
         personal group, and only if it is in the session's writable set) from the session's \
         principal stamp. It answers a question about the caller's identity, not about any \
         row a viewer predicate could filter.",
    ),
    (
        "edge.rs",
        "is_in_force",
        "READ of one `edges` row by primary key, returning only whether it is in force. Its \
         callers are the DS edge-factor wiring deciding whether to fire on an edge the SAME \
         transaction just created or fetched; the edge's authority was decided by the \
         statement that produced its id, and `edges_tenancy` on the stamped connection still \
         backstops the read.",
    ),
    (
        "frame.rs",
        "create",
        "WRITE into `frames`, one of migration 077 section 2b's instance-wide REGISTRIES whose \
         WITH CHECK carries the static `TenancyDecl::instance_wide()` arm. Widened so \
         `ensure_binary_frame` can run inside the DS wiring's stamped transaction.",
    ),
    (
        "context.rs",
        "create",
        "WRITE into `contexts`; same instance-wide REGISTRY argument as `frame.rs::create`. \
         Widened so `create_context` writes on its caller's stamped transaction.",
    ),
    (
        "frame.rs",
        "create_refinement",
        "WRITE into `frames` (a refinement row); same instance-wide REGISTRY argument as \
         `frame.rs::create` — the static WITH CHECK arm admits it, and there is no tenant \
         content to filter.",
    ),
    (
        "frame.rs",
        "get_intra_evidence_locality_factor",
        "READ of one `frames` row's property by primary key — registry configuration consumed \
         by the combination arithmetic, not tenant content. Widened to ride the DS wiring's \
         transaction.",
    ),
    (
        "frame.rs",
        "get_per_frame_evidence_type_weights",
        "READ of one `frames` row's property by primary key; same argument as \
         `get_intra_evidence_locality_factor`.",
    ),
    (
        "mass_function.rs",
        "backfill_evidence_type_where_untyped",
        "WRITE: `UPDATE mass_functions SET evidence_type` for the legacy evidence-type backfill \
         (backlog bc06ec6f), only on rows still untyped. Maintenance connection only (the binary \
         refuses an unset MAINTENANCE_DATABASE_URL); the backfill is corpus-wide by definition, \
         so there is no viewer to filter by.",
    ),
    (
        "mass_function.rs",
        "clear_claim_belief",
        "WRITE: `UPDATE claims` clearing the cached belief columns. Authorised by claims_tenancy's \
         WITH CHECK on the caller's stamped connection, like `update_claim_belief`.",
    ),
    (
        "mass_function.rs",
        "delete_edge_bbas",
        "WRITE: DELETE of the `mass_functions` rows keyed on the given edges, the cascade half of \
         a dedup, a retraction or a match-candidate retirement. Nothing to filter by viewer: a \
         privileged session runs the plain DELETE, and any other session goes through migration \
         115's `epigraph_cascade_delete_edge_bbas`, which reads the SESSION's own groups and \
         writable set, admits only the rows it may delete, refuses the whole call (CD02) \
         otherwise, and audits each call that deleted anything.",
    ),
    (
        "mass_function.rs",
        "delete_for_edge",
        "WRITE: DELETE from `mass_functions` for one edge's slot, the retraction half of a \
         re-combination. Delegates to `delete_edge_bbas` (cause `retraction_cascade`), so it is \
         authorised by migration 115's cascade definer on the caller's connection, not by a \
         viewer.",
    ),
    (
        "mass_function.rs",
        "untyped_provenance_page",
        "READ of every tenant's untyped `mass_functions` rows with their stored provenance, for \
         the legacy evidence-type backfill (backlog bc06ec6f). Maintenance connection only: a \
         per-viewer page would leave every other tenant's rows untyped while reporting the run \
         complete.",
    ),
    (
        "mass_function.rs",
        "update_claim_belief",
        "WRITE: `UPDATE claims SET belief/plausibility/...`, the statement \
         `submit_ds_evidence` was refused at on a clean schema. MEASURED as `epigraph_app`: \
         unstamped -> row-level security refusal; stamped from the claim's owner -> UPDATE 1. \
         Widened so the BBA and the belief it implies commit as one unit.",
    ),
    (
        "mass_function.rs",
        "update_claim_classification",
        "WRITE: `UPDATE claims SET classification`, followed by a mass_functions COUNT that \
         already carries the `{VISIBILITY:mass_functions}` marker. Same WITH CHECK argument as \
         `update_claim_belief`.",
    ),
    (
        "workflow.rs",
        "head_by_canonical",
        "READ of `workflows` by `canonical_name` (latest generation), for batch H-b's H3 check \
         of the workflow a step op names. Since migration 183 (ruling R-74) `workflows` carries \
         its plan's tenancy and row security, so the stamp of the connection it runs on bounds \
         what it sees: it runs on the step op's system-agent-stamped transaction; a caller \
         predicate could only hide the head an authority check is made against.",
    ),
    (
        "perspective.rs",
        "set_reliability_map",
        "WRITE of one caller-named `perspectives` row's reliability map (the body the pool \
         forms and `set_source_reliability_conn` share; executor-generic since the batch H-b \
         review so the MCP tool can run it on its stamped transaction and count the rows). \
         There is no read to filter: `perspectives`' row security decides the UPDATE with the \
         executor's stamp, and it stays the one ungated write `write_gate_lint` registers.",
    ),
    (
        "security_event.rs",
        "admin_grant_is_live",
        "READ of `oauth_clients` by primary key (batch H-b review: the workflow admin arm's \
         re-check, migration 111's ADM02 predicate). `oauth_clients` deliberately carries no row \
         security and no policy (077 section 9: the token mint must update it), so there is \
         nothing for a viewer to filter; the one row it reads is the caller's own token client.",
    ),
    (
        "workflow.rs",
        "record_submitter",
        "WRITE of one `workflows` row's `metadata.epigraph_submitted_by`, once (batch H-b, H3), \
         on the plan walk's own system-agent-stamped transaction. Row security (migration 183) \
         admits the UPDATE of a row that stamp reads; there is no read to filter.",
    ),
    (
        "workflow.rs",
        "submitter_of",
        "READ of one `workflows` row's recorded submitter (batch H-b, H3): an authority check's \
         input on the caller's or the system agent's stamped transaction, bounded by \
         `workflows`' row security (migration 183); not a disclosure.",
    ),
    (
        "workflow.rs",
        "find_root_by_canonical",
        "READ of `workflows` by `(canonical_name, generation)`: the ingest executor's \
         idempotency gate, on the plan walk's system-agent-stamped transaction. Since migration \
         183 (ruling R-74) `workflows` carries its plan's tenancy and row security, so the \
         stamp of the connection it runs on bounds what it sees: a row that stamp cannot read \
         is absent here, and the executor then refuses rather than write under it (it re-reads \
         the row after `insert_root`).",
    ),
    (
        "workflow.rs",
        "insert_root",
        "WRITE: `INSERT INTO workflows ... ON CONFLICT (canonical_name, generation) DO \
         NOTHING`, with the row's tenancy declared by the caller (migration 183: never \
         defaulted; the row-security WITH CHECK asks that the stamp writes the owner group). On \
         the plan walk's own transaction for COHESION, so a workflow row cannot survive the \
         rollback of the walk that wrote it.",
    ),
    // ── U017 (backlog fe874d2a): `deprecate_workflow` retires a hierarchical
    //    workflow as a unit, on the ingest system agent's stamped transaction.
    (
        "claim.rs",
        "deprecate_claim_if_current",
        "UPDATE `claims` with `deprecate_claim`'s SET list plus `AND is_current`, so \
         `rows_affected` means the call retired the row. A write by primary key: the control is \
         `claims_tenancy`'s `WITH CHECK` against the connection's GUCs (the flat \
         `deprecate_workflow` path runs it on the caller's stamped transaction; the \
         hierarchical path uses `retire_for_workflow_deprecation` below), exactly as for \
         `deprecate_claim` above.",
    ),
    // Backlog de65d02f: `deprecate_claim_if_current` now delegates here, so the
    // typed retirement record can name the actor on a privileged session.
    (
        "claim.rs",
        "deprecate_claim_if_current_by",
        "The body of `deprecate_claim_if_current` (which calls it with no actor): the same \
         UPDATE by primary key plus the typed retirement record, whose `retired_by` falls back \
         to the named actor only on a privileged session (migration 398's guard stamps the \
         session principal on an application one). The control is `claims_tenancy`'s \
         `WITH CHECK`, exactly as for `deprecate_claim_if_current` above; its only other \
         caller is the operator's withdrawal on the maintenance connection.",
    ),
    // Backlog 1767f2ae: the hierarchical deprecation MARKS what it retires, and a
    // later generation or `add_step` that reuses the claim revives it.
    (
        "claim.rs",
        "retire_for_workflow_deprecation",
        "UPDATE `claims` with `deprecate_claim_if_current`'s SET list plus a properties marker \
         recording the row's own prior truth value. A write by primary key on the caller's \
         stamped transaction: the control is `claims_tenancy`'s `WITH CHECK`, as for \
         `deprecate_claim_if_current` above, which it replaces on the hierarchical path.",
    ),
    (
        "claim.rs",
        "revive_workflow_deprecation_retired",
        "UPDATE `claims` by primary key that undoes a MARKED retirement (current again, the \
         recorded truth value back), for a claim the caller's walk or `add_step` already reads \
         and links on its stamp. Its one subquery (`NOT EXISTS ... supersedes = c.id`) projects \
         nothing. The control is `claims_tenancy`'s `WITH CHECK`; the callers run it in a \
         savepoint, so a refusal leaves the claim as it was.",
    ),
    (
        "workflow.rs",
        "exists",
        "READ of `workflows` only: whether a row with this id is visible, for \
         `deprecate_workflow`'s dispatch between a flat claim and a hierarchical row. Since \
         migration 183 (ruling R-74) `workflows` carries its plan's tenancy and row security, \
         so the stamp of the connection it runs on bounds what it sees: on the caller's stamped \
         transaction a row declared into a group it does not read answers false, like an \
         unknown id.",
    ),
    (
        "workflow.rs",
        "lineage_descendants",
        "READ of `workflows` only: the rows descended from one through `parent_id` (the cascade \
         set of `deprecate_workflow`). Since migration 183 (ruling R-74) `workflows` carries \
         its plan's tenancy and row security, so the stamp of the connection it runs on bounds \
         what it sees: on the caller's stamp the rows the caller reads. A cascade whose \
         lineage has a row outside that set is refused (`canonical_names_of` + migration 202's \
         hidden-rows check), never deprecated in part.",
    ),
    (
        "workflow.rs",
        "canonical_names_of",
        "READ of `workflows` only: the distinct `canonical_name`s of a cascade's target rows, \
         which `deprecate_workflow` hands to migration 202's hidden-rows check. Since migration \
         183 (ruling R-74) `workflows` carries its plan's tenancy and row security, so the \
         stamp of the connection it runs on (the caller's) bounds what it sees; the targets \
         were themselves read on that stamp, and there is no read for a viewer to filter.",
    ),
    (
        "workflow.rs",
        "executed_structural_claims",
        "READ of `edges`/`claims`/`workflows`: the level 0-2 claims a hierarchical workflow \
         `executes`, each with whether another live workflow executes it. It plans the WRITE \
         that follows (carries a `VISIBILITY-EXEMPT: WRITE path` note), on the ingest system \
         agent's stamped transaction that owns these claims; the caller's authority is the \
         workflow authority rule, not read visibility, so no caller viewer is spliced.",
    ),
    (
        "workflow.rs",
        "max_generation_by_canonical",
        "READ of `workflows` only: the highest generation of one `canonical_name`, which \
         numbers the generation `improve_workflow_hierarchy` creates (executor-generic since \
         migration 183). Its numbering caller runs it on the ingest system agent's stamp, the \
         identity whose plan walk writes that generation, so `workflows`' row security bounds it \
         to the groups that agent ingests into; a caller viewer predicate could hide a \
         group-private head and number a generation below it. MCP `find_workflow`'s \
         `latest_generation` disclosure runs it on the CALLER's stamped read, where the same \
         row security bounds it to the rows the caller reads. Returns one integer.",
    ),
    (
        "workflow.rs",
        "set_goal_embedding",
        "WRITE of one `workflows` row's `goal_embedding` by primary key, best-effort after an \
         ingest committed (migration 183 made it executor-generic). Since migration 183 the row \
         carries its plan's tenancy under row security, so every production caller runs it on \
         the ingest system agent's stamped transaction (the identity that wrote the row and \
         reads its group); the CLI backfill runs it on its maintenance connection. There is no \
         read for a viewer to filter.",
    ),
    (
        "workflow.rs",
        "tenancy_of",
        "READ of `workflows` only: one row's `(visibility, owner_group_id)` by primary key, so \
         a write that EXTENDS a plan (a step `add_step` adds, a new generation an ingest \
         creates) takes the row's tenancy (ruling R-98). It runs on the ingest system agent's \
         stamped transaction that writes the extension, so `workflows`' row security bounds it \
         to the rows that stamp reads; the caller's authority is `require_workflow_authority` \
         over the same row, and a reader's view is `tenancy_as_viewer`.",
    ),
    (
        "workflow.rs",
        "executes_plan_indices",
        "READ of `edges`: the target, `plan_index` and publicness of each live `executes` edge \
         of one workflow, which decides the `plan_index` of the one edge `add_step` writes; no \
         existing edge is written. It runs on the ingest system agent's stamped transaction, \
         so it is bounded to what that stamp may read, and an index is written only when every \
         edge it read is public, so the index discloses nothing a reader of the new public \
         edge could not read; the caller's authority is the workflow authority rule, not read \
         visibility, so no caller viewer is spliced.",
    ),
    (
        "workflow.rs",
        "retired_plan_indices",
        "READ of `edges`: the `plan_index` of each PUBLIC retired `executes` edge between one \
         workflow and one step, which decides the `plan_index` of the one edge `add_step` writes \
         when it puts that step back. As `executes_plan_indices`: it runs on the caller's \
         stamped transaction, so row security bounds it to what that stamp may read, only after \
         the plan's workflow authority admitted the caller; and an ordinal is used only when \
         every live `executes` edge read is public. On a group-private plan none is used and the \
         step is written unindexed, so no former position of a private plan is disclosed.",
    ),
    // Backlog 8a168dd6 (F-PR18a-B1): the security-event read moved onto the
    // caller's stamped connection, so the repo fn became executor-generic.
    (
        "security_event.rs",
        "query",
        "READ of `security_events` with optional agent / type / time / failures filters. The \
         table has no visibility or owner_group_id column: its rows are decided by row security, \
         `security_events_read` (migration 169), which admits a session's own events (minus the \
         cascade-audit types) or an elevated / instance-admin session, keyed on the principal of \
         the connection passed in. `routes/audit.rs` passes the caller's stamped `read_as` \
         connection, so the policy filters for that caller, and so does `routes/timeline.rs`. A \
         Viewer would have nothing to add to the policy.",
    ),
    // Backlog 02b9337d: the agent timeline, for the agent and administrators.
    (
        "security_event.rs",
        "session_reads_every_principal",
        "READ of the session's own standing through the definers the `security_events_read` \
         policy calls (migration 169's administrator arm). It names no table, so there is no \
         predicate to splice.",
    ),
    (
        "activity.rs",
        "list_by_agent",
        "READ by agent of `activities` (no visibility or owner_group_id column, no row \
         security), so there is no predicate to splice. Its one caller, routes/timeline.rs, \
         admits the agent itself or an administrator first, on the same stamped connection.",
    ),
    // The assess route's writer record (backlog batch B19).
    (
        "event.rs",
        "insert_on",
        "WRITE, append-only, of one `events` row on the caller's executor (the assess route's \
         transaction), so the event commits or rolls back with the write it records. `events` has \
         no visibility or owner_group_id column and this function reads nothing, so there is no \
         predicate a Viewer could be spent on; reads of `events` go through `list_events`, which \
         applies the viewer.",
    ),
    (
        "write_record.rs",
        "record_call",
        "WRITE, append-only (backlog 49efaec1): one `tool.invoked` row through `insert_on` above, \
         for the same reason. Returns nothing.",
    ),
    (
        "paper.rs",
        "licence",
        "READ of `papers.licence` for one paper id (migration 226), on the ingest's own \
         stamped transaction, for the paper that transaction just got-or-created: since \
         migration 246 `papers` has row security, so the row is admitted only because the \
         ingesting session may read it, and the answer is one operator-set licence string, \
         never claim content. `None` means all rights reserved.",
    ),
    (
        "paper.rs",
        "planned",
        "READ of the id and title of the `papers` row a write declared with `decl` would \
         reuse, the same in-scope lookup as `find_in_scope`, on the writer's stamped \
         transaction: the declaration, not a viewer, is the filter, and the row security \
         of that transaction still hides every other group's row. With no such row it \
         reads nothing more and returns the id a new row is to take (derived for a public \
         row, random for a group's copy).",
    ),
    (
        "paper.rs",
        "find_in_scope",
        "READ of the id of the `papers` row a write declared with `decl` would reuse \
         (migration 246), on the writer's stamped transaction: the declaration, not a \
         viewer, is the filter (a member sees its group's row and the public one and must \
         pick the declared scope's), and the row security of that transaction still \
         hides every other group's row. One id, no content.",
    ),
    (
        "paper.rs",
        "find_in_scope_ignoring_case",
        "READ of one `papers` id, as `find_in_scope`: the same declared-scope predicate on the \
         same stamped transaction, the DOI compared without regard to letter case.",
    ),
    (
        "paper.rs",
        "registered_row",
        "READ-BACK of the one `papers` row `get_or_create` just returned, on the same \
         stamped transaction, for `POST /api/v1/papers`'s response; the row security of \
         that transaction admits it because the caller wrote or reads it.",
    ),
    // EPIGRAPH_COMPOUND_WRITE_GUARD's role test (backlog 7435772c), also
    // EPIGRAPH_CONTRADICT_COMPOUND_GUARD's decomposition test (backlog b4c2fc2f).
    (
        "claim_role.rs",
        "is_compound_by_definer",
        "READ of one boolean, `public.epigraph_claim_is_compound($1)`, migration 193's SECURITY \
         DEFINER role test over `edges` (an in-force `decomposes_to` out-edge), on the whole graph \
         by design: role is structural, so a caller who cannot see a compound's decomposition must \
         still be guarded. It returns no row, id or content. Its two callers never learn the \
         bit about a claim the caller cannot read: `compound_write_guard::decide` first checks \
         the claim is visible to the caller (`visible_claim_ids`, viewer-spliced) and answers an \
         unreadable claim as not-a-compound, and `contradiction_guard::decide` (backlog \
         b4c2fc2f) runs only after its writer read the target's content on the caller's \
         viewer-spliced transaction. The second caller uses the bit the other way round: a \
         decomposition the caller cannot see turns its warning OFF (the target's cache is \
         derived from its parts whoever can see them). So a reader of a compound-text claim \
         learns whether it has a decomposition it cannot see, the same bit \
         `compound_write_guard` already discloses for a readable claim and migration 193 \
         accepts.",
    ),
    (
        "claim_role.rs",
        "compounds_among_by_definer",
        "READ of ids the caller passed in: `is_compound_by_definer` for each of several claims. \
         Its one caller is a batch of an operator command, on the maintenance connection.",
    ),
    // Backlog 30c84267: the experiment-loop and method-catalog handlers run
    // every statement on the caller's stamped transaction or read, so the repo
    // functions they reach on it take a generic executor. Every `&PgPool`
    // caller (the `epigraph-cli` binaries) compiles unchanged.
    // `ExperimentRepository::create` and `ExperimentResultRepository::create`
    // (one row: the lint keys on file and name).
    (
        "experiment.rs",
        "create",
        "INSERT of one `experiments` or `experiment_results` row, which takes its parent's \
         tenancy at INSERT and is admitted only for a session that writes that group (migration \
         426, backlog 75d6dd3c), so a `&Viewer` would have nothing to add; the API's callers gate \
         on the hypothesis first. Widened so `routes/experiment_loop.rs` writes the row with its edge on ONE \
         stamped transaction. SCOPE: executor only; the SQL is unchanged.",
    ),
    // `ExperimentRepository::get` and `ExperimentResultRepository::get`.
    (
        "experiment.rs",
        "get",
        "READ of one `experiments` or `experiment_results` row by id; the FROM is that table \
         alone and it joins nothing. Since migration 426 (backlog 75d6dd3c) each row carries its \
         parent's tenancy under FORCEd row security, so the session stamp's policy filters it. \
         `routes/experiment_loop.rs` reads the RESULT row (`ExperimentResultRepository::get`) on \
         the caller's stamped transaction after `require_experiment_hypothesis` has read the \
         hypothesis through the viewer and tied the result to the experiment. \
         `ExperimentRepository::get` shares this row because the lint keys on file and name: \
         `routes/experiment_loop.rs::get_experiment` runs it on the caller's stamped connection \
         after `hypothesis_target_of` has read the hypothesis through the viewer, and the CLI on \
         `&PgPool`. SCOPE: executor only; the SQL is unchanged.",
    ),
    (
        "experiment.rs",
        "add_measurements",
        "UPDATE of one `experiment_results` row by id (appends measurements). The row carries \
         its experiment's tenancy under FORCEd row security (migration 426, backlog 75d6dd3c), \
         and the UPDATE is admitted only for a session that writes its owner group; \
         `routes/experiment_loop.rs::add_measurements` runs it after the hypothesis write gate, \
         on the caller's stamped transaction. SCOPE: executor only; the SQL is unchanged.",
    ),
    (
        "method.rs",
        "insert",
        "INSERT of one `methods` row. `methods` is global reference data with no tenancy columns \
         and no row security (see `method.rs::get`), so there is no predicate for a viewer to \
         add. Widened so `routes/experiments.rs::add_method` writes the method and its capability \
         links on ONE stamped transaction. SCOPE: executor only; the SQL is unchanged.",
    ),
    (
        "method.rs",
        "link_capability",
        "UPSERT of one `method_capabilities` row. The relation has no tenancy columns and no row \
         security, like `methods` (see `get_methods_for_capability`). Widened so \
         `routes/experiments.rs::add_method` links capabilities on the transaction that wrote \
         the method. SCOPE: executor only; the SQL is unchanged.",
    ),
    (
        "method.rs",
        "find_by_embedding",
        "READ of `methods` ranked by vector similarity; the FROM is `methods` and a one-row \
         query-vector CTE, nothing else. `methods` has no tenancy columns and no row security \
         (see `method.rs::get`). Widened so `routes/experiments.rs::find_methods` reads on the \
         caller's stamped connection. SCOPE: executor only; the SQL is unchanged.",
    ),
    (
        "method.rs",
        "get_capabilities",
        "READ of `method_capabilities` by `method_id`; the FROM is that table alone. It has no \
         tenancy columns and no row security (see `get_methods_for_capability`). Widened so \
         `routes/experiments.rs::find_methods` reads it on the connection that found the methods. \
         SCOPE: executor only; the SQL is unchanged.",
    ),
    (
        "mass_function.rs",
        "store",
        "The `perspective_id = NULL` wrapper over `store_with_perspective` (same INSERT, same \
         write-side control: `mass_functions` takes its claim's tenancy and `WITH CHECK` admits \
         only a writer of that group). Widened so \
         `routes/experiment_loop.rs::analyze_result` stores its error-derived BBA on the \
         caller's stamped transaction, where that check sees the caller's writable set; on the \
         unstamped application pool it refused every group-owned hypothesis. SCOPE: executor \
         only; the SQL is unchanged.",
    ),
    (
        "paper.rs",
        "source_digest",
        "READ of `papers.source_digest` for one paper id (migration 377), on the caller's \
         stamped read (`query_paper`) or the ingest's own transaction, for the paper row that \
         session just found through the viewer-spliced document-key lookup or got-or-created: \
         `papers` has row security (246), so the row is admitted only because that session may \
         read it, and the answer is one BLAKE3 hex string, never claim content.",
    ),
    (
        "workflow.rs",
        "set_embed_opt_out",
        "UPDATE `workflows` SET `embed_opt_out = true` by primary key (migration 382, backlog \
         58b5433e), for an `ingest_workflow` with `embed: false` (REST and MCP) on the row its \
         plan walk just wrote, on the ingest's own caller-stamped transaction. A write, so the \
         control is 183's `workflows_update` and 237's owner-scoped `workflows_update_owner` \
         against the connection's GUCs; `rows_affected` tells the caller a refused set, which \
         refuses the ingest. No read for a viewer to filter; no content leaves.",
    ),
    (
        "workflow.rs",
        "set_portability",
        "UPDATE `workflows` SET `metadata` (its portability marker and plan-digest keys only) by \
         primary key (backlog 893cb6d6), for `set_workflow_portability` (MCP) on the act's own caller-stamped \
         transaction, after the tool's workflow-authority gate. A write, so the control is 183's \
         `workflows_update` and 237's owner-scoped `workflows_update_owner` against the \
         connection's GUCs; `rows_affected` tells the caller a refused set, which it refuses. No \
         read for a viewer to filter; no content leaves.",
    ),
    (
        "workflow.rs",
        "stored_portability",
        "READ of `workflows` only: the `metadata` portability marker and its plan digest by \
         primary key (backlog 893cb6d6), asked by `set_workflow_portability` and \
         `start_workflow_run` (MCP) on the act's own caller-stamped transaction, so 183's \
         `workflows_read` row security bounds it: a hidden row reads `None`, the same answer as a \
         missing one (both answer not-found). A viewer predicate would restate the policy; no \
         content leaves.",
    ),
    (
        "workflow.rs",
        "lock_stored_portability",
        "LOCKING READ (`FOR NO KEY UPDATE`) of `workflows` only: the portability marker and its plan \
         digest by primary key (backlog 893cb6d6), asked by `set_workflow_portability` (MCP) \
         after its workflow-authority gate on the act's own caller-stamped transaction. A \
         locking read must pass 183's `workflows_read` and 237's owner-scoped \
         `workflows_update_owner`, so only a writer of the owner group reads (and locks) the \
         row; anyone else reads `None` and is refused. No content leaves.",
    ),
    (
        "workflow.rs",
        "embed_opt_out_any",
        "READ of `workflows` only: whether any of the given ids has `embed_opt_out` set, or is \
         not readable (fail closed), by primary key (migration 382). Asked by `add_step` and \
         `evolve_step` (REST and MCP) and by the ingest entry points, each on the act's own \
         caller-stamped transaction, so 183's `workflows_read` row security bounds it; a hidden \
         row answers `true`, the same answer as an opted-out one, so it is no oracle beyond the \
         one boolean the act already decides on. A viewer predicate would restate the policy; \
         no content leaves.",
    ),
    // Backlog 7200fafd: decompose_claims' "already decomposed" and edge-dedup
    // probes on the application login.
    (
        "edge.rs",
        "decomposition_exists",
        "READ of one nullable boolean, `public.epigraph_decomposition_exists($1, $2)`, migration \
         379's SECURITY DEFINER existence test over `edges` (an in-force `decomposes_to` edge \
         parent->child, or parent->any), whatever the edge's visibility by design: the run must \
         not decompose or wire a parent twice because the first decomposition is private to a \
         group it is not in. The definer gates on 115's `epigraph_session_writes_node(parent, \
         'claim')`, read from the stamped session's writable set, and answers NULL to anyone \
         who does not WRITE the parent, so only a writer learns the bit. It returns no id, \
         count, owner or content, and there is no viewer filter to splice.",
    ),
    (
        "edge.rs",
        "decomposed_parents_by_definer",
        "READ of the batched form of `decomposition_exists`: `unnest($1::uuid[])` filtered by \
         migration 379's SECURITY DEFINER `public.epigraph_decomposition_exists(id) IS TRUE` \
         over `edges`. It returns only ids the CALLER passed in (no row of `edges` or `claims` \
         leaves the definer), and an id comes back only when the stamped session WRITES that \
         parent (115's `epigraph_session_writes_node`) and it has an in-force `decomposes_to` \
         edge: one bit per caller-supplied id, never a count or an owner.",
    ),
    (
        "frame.rs",
        "write_property",
        "WRITE of one key of one `frames.properties` row by primary key, the single-key \
         UPDATE behind `set_property` (pool) and `set_validated_belief_profile` (connection). \
         It returns only the seen and changed counts of that one row, no tenant content. \
         Migration 117's owner-scoped UPDATE policy on `frames` gates which rows the session \
         may change. Generic over the executor so the maintenance-only operator verb \
         `epigraph-operator frame-belief-profile set` can run it inside the transaction that \
         checks migration 404 queued the frame's recompute. SCOPE: executor only; the SQL is \
         unchanged.",
    ),
    (
        "webhook.rs",
        "insert",
        "WRITE of one `webhook_subscriptions` row the caller built; nothing is returned and the \
         table carries no tenancy to filter (a subscription belongs to its `agent_id`). Generic \
         over the executor so `insert_within_limit` can run it in the transaction that counted \
         the principal's subscriptions. SCOPE: executor only; the SQL is unchanged.",
    ),
    (
        "cluster_run.rs",
        "temp_file_limit",
        "READ of the server setting `temp_file_limit` of the caller's own session; reads no \
         table, so there is no row to filter.",
    ),
];

/// A generic-executor repo fn must spend a viewer, or say in writing why it has
/// none — the same rule [`every_conn_taking_repo_fn_takes_a_viewer_or_is_exempt`]
/// applies to `*_conn` siblings, for the shape PR-27 introduced.
///
/// # Why a second test rather than widening the first
///
/// The `_conn` rule keys on the NAME (`ends_with("_conn")`) and then on
/// `params.contains("PgConnection")`. A function written
/// `pub async fn f<'e, E: sqlx::PgExecutor<'e>>(executor: E, …)` matches
/// NEITHER: it has no `_conn` suffix, and its executor type lives in the generic
/// list rather than the parameter list. Widening the first test cannot reach it,
/// because the name filter drops it before the parameter filter ever runs.
///
/// That matters because the generic form accepts a `&mut PgConnection`, so it is
/// a connection-taking repo function by capability even though it is not one by
/// spelling — and PR-27 made it the recommended shape for the single-statement
/// majority. Without this test the hazard the `_conn` rule's own assert message
/// names would simply have a second, unguarded spelling: a read written in the
/// generic form without a `Viewer` would be invisible to
/// [`every_viewer_taking_repo_fn_that_runs_sql_spends_the_viewer`] (which filters
/// on `params.contains("Viewer")`) while `no_unscoped_pool.rs` counted its call
/// site as converted, because the `.db_pool` access is gone.
///
/// # Non-vacuity
///
/// The floor is a floor, not the measurement: 188 such functions exist as of
/// PR-27, and a later shard widening more must not have to edit this number. A
/// scanner that stopped matching declarations would fall under it and fail here
/// rather than passing over an empty set.
#[test]
fn every_executor_taking_repo_fn_takes_a_viewer_or_is_exempt() {
    let mut without: Vec<(String, String)> = Vec::new();
    let mut with_viewer = 0usize;

    for f in repo_fns() {
        // Both spellings of the bound: the explicit generic PR-27 used, and
        // `impl PgExecutor<'_>` in argument position, which is equivalent for a
        // single use and would otherwise slip past a generics-only check.
        //
        // And `sqlx::Acquire`, which accepts a `&mut PgConnection` (and a
        // `&PgPool`) the same way: `EvidenceRepository::create` takes it so its
        // write and the de-duplication after it run in one transaction or
        // savepoint (migration 171). Same capability, same rule.
        if !(f.generics.contains("PgExecutor")
            || f.params.contains("PgExecutor")
            || f.generics.contains("Acquire<")
            || f.params.contains("Acquire<"))
        {
            continue;
        }
        if f.params.contains("Viewer") {
            with_viewer += 1;
        } else {
            without.push((f.file, f.name));
        }
    }
    without.sort();
    without.dedup();

    assert!(
        with_viewer + without.len() >= 150,
        "found only {} generic-executor repo fns — 188 existed when this lint was written, so \
         the scanner is not matching declarations and this lint would pass vacuously",
        with_viewer + without.len()
    );

    let mut want: Vec<(String, String)> = EXECUTOR_WITHOUT_VIEWER
        .iter()
        .map(|(f, n, _)| ((*f).to_string(), (*n).to_string()))
        .collect();
    want.sort();

    assert_eq!(
        without, want,
        "\n\nThe set of viewer-less generic-executor repo fns changed. A `PgExecutor` parameter \
         accepts a connection, so this is a connection-taking repo function whatever it is \
         called, and one written WITHOUT a Viewer is invisible to \
         `every_viewer_taking_repo_fn_that_runs_sql_spends_the_viewer` AND counts as converted in \
         `no_unscoped_pool.rs`. If the new function is a read, give it a `&Viewer` and splice the \
         marker. If it genuinely has nothing to filter, add it to EXECUTOR_WITHOUT_VIEWER with a \
         reason naming the table and why.\n"
    );

    for (file, name, reason) in EXECUTOR_WITHOUT_VIEWER {
        assert!(
            reason.len() > 80,
            "the reason for {file}::{name} is {} chars. State the table and why it has no \
             tenancy to filter on, not a label.",
            reason.len()
        );
    }
}

/// The unconditional `unwrap_or(&[])` bind form and a SPLICED statement must
/// never appear in the same repo function.
///
/// # What the hazard is, in terms of the mechanism
///
/// `Viewer::render_fragment` short-circuits a `Bypass` viewer to `" "`, so a
/// `Bypass` splice "can never emit a `$`". `group_bind()` returns `None` for
/// `Bypass` to match, and `splice_write`'s own doc states the consequence: the
/// conditional bind at the call site "is not optional" — `writable_bind()`
/// returning `None` for `Bypass` "is what makes the guard and the rendered arity
/// agree". `unwrap_or(&[])` discards exactly that `None`. On a spliced string it
/// binds a parameter the rendered SQL has no placeholder for, so the guard and
/// the arity disagree and the statement's correctness depends on which viewer
/// shape arrives at runtime.
///
/// # Why this is a lint and not a bug report
///
/// `F-unconditional-group-bind-on-base` alleged this was live. It was CLOSED as
/// not-reproducible: the sites that `unwrap_or(&[])` are all FIXED-ARITY
/// statements — `sqlx::query!` macro sites, which need a compile-time literal
/// and so carry the predicate verbatim, plus one static `query_as` — where the
/// predicate is unconditionally present and the bind always has its placeholder.
/// Re-measured here at the time this lint was written and still true: **zero**
/// functions combine the two.
///
/// A measurement that has to be redone by hand is not a control. This keeps the
/// finding closed by construction, so the next author who adds `unwrap_or(&[])`
/// beside a splice learns it from a build failure rather than from a re-audit
/// that may not happen.
///
/// # The granularity is the FUNCTION, and that is a deliberate over-approximation
///
/// It reports a function that has a spliced statement somewhere and an
/// unconditional bind somewhere, without proving they are the same statement.
/// That direction is the safe one — it can only refuse a mixture, never permit
/// one — and it matches the granularity the rest of this file already uses for
/// [`SPENT_MARKERS`]. A function that legitimately needs both would be a real
/// finding to argue in review, not a false alarm to suppress: today none exists.
#[test]
fn no_spliced_statement_binds_the_unconditional_group_array() {
    // The form that discards the `None` a Bypass viewer produces.
    const UNCONDITIONAL_BINDS: &[&str] = &[
        "group_bind().unwrap_or(",
        "writable_bind().unwrap_or(",
        "bypass_bind().unwrap_or(",
    ];
    // The forms that build a statement whose predicate can be absent.
    const SPLICED: &[&str] = &[".splice(", ".splice_write("];

    let fns = repo_fns();
    let mut offenders = Vec::new();
    let mut spliced_fns = 0usize;
    let mut unconditional_fns = 0usize;

    for f in &fns {
        let splices = SPLICED.iter().any(|m| f.body.contains(m));
        let unconditional = UNCONDITIONAL_BINDS.iter().any(|m| f.body.contains(m));
        if splices {
            spliced_fns += 1;
        }
        if unconditional {
            unconditional_fns += 1;
        }
        if splices && unconditional {
            offenders.push(format!("  {}:{} — {}", f.file, f.line, f.name));
        }
    }

    // NON-VACUITY, both halves. A scanner that matched no splices, or no
    // unconditional binds, would report a clean tree forever — and this lint's
    // whole claim is that the two populations are large and DISJOINT, which is
    // only worth asserting while both are non-empty. Floors, not measurements:
    // 180 spliced and 30 unconditional when this was written.
    assert!(
        spliced_fns >= 120,
        "found only {spliced_fns} repo fns that splice a viewer — the scanner is not matching \
         bodies and this lint would pass vacuously over an empty set"
    );
    assert!(
        unconditional_fns >= 20,
        "found only {unconditional_fns} repo fns using the unconditional `unwrap_or` bind form. \
         That form is legitimate at a fixed-arity macro site, and this lint's claim is that it \
         never meets a splice — if the population is empty, the claim is vacuous"
    );

    assert!(
        offenders.is_empty(),
        "\n\nThese repo functions build a SPLICED statement and also bind a viewer array with \
         the unconditional `unwrap_or(..)` form:\n{}\n\n\
         A `Bypass` viewer renders the fragment as a single space and emits no placeholder, so \
         `group_bind()` / `writable_bind()` return `None` and the call site must bind nothing. \
         `unwrap_or(&[])` discards that `None` and binds anyway, so the guard and the rendered \
         arity disagree.\n\n\
         Fix: use the conditional form the mechanism is built around —\n\
         `if let Some(g) = viewer.group_bind() {{ q = q.bind(g); }}`\n\n\
         The unconditional form is correct ONLY at a `sqlx::query!` macro site, where the \
         predicate is a compile-time literal of fixed arity and its placeholder is always \
         present. Those sites do not splice, which is why the two never meet.\n",
        offenders.join("\n")
    );
}

/// The lint and the repo layer must not drift to spellings of the marker that
/// only one of them knows.
///
/// There are exactly TWO spellings, and both are constants in `visibility.rs`:
/// [`epigraph_db::visibility::VISIBILITY_MARKER_PREFIX`] and, since PR-13,
/// [`epigraph_db::visibility::EDGE_VISIBILITY_MARKER_PREFIX`]. The second exists
/// because the marker's alias is a text substitution and not a dispatch key —
/// `e` names `edges` in `repos/atlas_leaf.rs` and `evidence` in
/// `repos/evidence.rs`, so the `edges` co-ownership fragment cannot be selected
/// by alias. See `visibility.rs`'s module docs.
///
/// WIDENED, NOT WEAKENED. A `.splice(` body carrying NEITHER spelling is still
/// an offender, which is the whole assertion: `splice` panics at runtime on a
/// marker-free literal, and this test turns that into a compile-time-shaped
/// failure. What changed is only that an `edges`-only statement is now
/// legitimate rather than reported.
#[test]
fn every_spliced_statement_carries_the_canonical_marker_spelling() {
    let prefix = epigraph_db::visibility::VISIBILITY_MARKER_PREFIX;
    let edge_prefix = epigraph_db::visibility::EDGE_VISIBILITY_MARKER_PREFIX;
    // Statements built with `format!` double their braces, so the marker reads
    // `/* {{VISIBILITY:` in source. Accept both spellings of the same thing.
    let doubled = prefix.replace('{', "{{");
    let edge_doubled = edge_prefix.replace('{', "{{");

    // The two prefixes must stay disjoint strings. If `EDGE_VISIBILITY` ever
    // became a superstring of `VISIBILITY` (or vice versa), `splice`'s two
    // substitution passes would capture each other's markers and this test
    // would accept a statement that filters nothing.
    assert!(
        !edge_prefix.contains(prefix) && !prefix.contains(edge_prefix),
        "the two marker spellings must not contain one another: \
         {prefix} / {edge_prefix}"
    );

    let mut offenders = Vec::new();
    for f in viewer_taking_fns() {
        if !f.body.contains(".splice(") {
            continue;
        }
        let carries = f.body.contains(prefix)
            || f.body.contains(&doubled)
            || f.body.contains(edge_prefix)
            || f.body.contains(&edge_doubled);
        if !carries {
            offenders.push(format!("  {}:{} — {}", f.file, f.line, f.name));
        }
    }

    assert!(
        offenders.is_empty(),
        "\n\nThese functions call `Viewer::splice` on SQL that carries neither \
         `{prefix}` nor `{edge_prefix}` (nor their `format!`-doubled forms \
         `{doubled}` / `{edge_doubled}`):\n{}\n\n\
         `splice` panics at runtime on a marker-free literal, so this would be \
         caught the first time the query executes — but only if a test touches \
         it. Catching it here makes it a compile-time-shaped failure.\n",
        offenders.join("\n")
    );
}

/// Every `edges` read that filters must use the EDGE spelling, and no other
/// table may.
///
/// This is the ratchet PR-13's conversion needs and the plain lint cannot give:
/// `visibility = 'public'` appears in both fragments, so a statement that
/// filters `edges` with the SINGLE-OWNER predicate spends its viewer, carries a
/// canonical marker, and passes every existing assertion here — while a
/// cross-group edge remains visible to a principal in only one of its two
/// owning groups. That is a leak that looks exactly like compliance.
///
/// The scan is textual and deliberately crude: for each marker, find the
/// nearest preceding binding of its alias inside the same statement and check
/// which table it names. It is therefore an approximation of the SQL parser
/// nobody wants to write here, and it is calibrated by
/// [`the_edge_marker_scanner_is_not_vacuous`] below.
///
/// # Two bounds this does NOT cover — state them rather than imply completeness
///
/// **1. Directory.** It reads [`repo_files`], i.e. `crates/epigraph-db/src/repos`
/// only. The other `.splice(` call sites in the workspace —
/// `epigraph-mcp/src/tools/{ds_auto,workflows,ds,link_epistemic}.rs` and
/// `epigraph-api/src/routes/cross_source.rs` — are outside it. Every one of
/// those filters `claims` today, so this is a reach limit and not a live leak;
/// an `edges` read added to a route handler or an MCP tool would evade it in
/// both directions. `epigraph-mcp/tests/tool_viewer_is_spent.rs` and
/// `epigraph-api/tests/viewer_route_table_lint.rs` already scan those trees and
/// are where the check would be widened.
///
/// **2. Marker sites only.** It resolves markers, so it is structurally blind
/// to the static `sqlx::query!` / `query_as!` transcriptions, which carry no
/// marker and spell the predicate inline. Those are the majority of PR-13's
/// converted `edges` surface (`edge.rs`, `paper.rs`, `provenance_chain.rs`,
/// `claim.rs`). A future `edges` read written as a macro with the single-owner
/// spelling spends its viewer, contains `visibility = 'public'`, carries no
/// `.splice(` and carries no marker — so it passes every check in this file,
/// including this one. The conversion is complete TODAY (no `edges` read
/// outside the documented exemptions still uses the single-owner form); it is
/// the RATCHET that covers the marker half only.
#[test]
fn every_edges_marker_uses_the_edge_spelling_and_no_others_do() {
    let mut plain_on_edges = Vec::new();
    let mut edge_on_other = Vec::new();

    for (file, src) in repo_files() {
        for (line, alias, is_edge, table) in markers_with_their_tables(&src) {
            match (table.as_deref(), is_edge) {
                (Some("edges"), false) => plain_on_edges.push(format!(
                    "  {file}:{line} — alias `{alias}` names `edges` but takes \
                     the single-owner predicate"
                )),
                (Some(t), true) if t != "edges" => edge_on_other.push(format!(
                    "  {file}:{line} — alias `{alias}` names `{t}`, which has no \
                     co_owner_group_id column"
                )),
                _ => {}
            }
        }
    }

    assert!(
        plain_on_edges.is_empty(),
        "\n\nThese `edges` reads filter on `owner_group_id` alone:\n{}\n\n\
         An edge whose endpoints are private to different groups G and H is \
         stored as (owner = G, co_owner = H) since migration 072. The \
         single-owner predicate shows it to any principal in G, including one \
         with no access to H's endpoint. Use `/* {{EDGE_VISIBILITY:<alias>}} */`.\n",
        plain_on_edges.join("\n")
    );
    assert!(
        edge_on_other.is_empty(),
        "\n\nThese non-`edges` reads use the EDGE marker:\n{}\n\n\
         `co_owner_group_id` exists only on `edges`; the rendered predicate \
         would be a runtime `column does not exist` error, which is \
         compile-time-clean.\n",
        edge_on_other.join("\n")
    );
}

/// The scanner above is an approximation, so it is calibrated rather than
/// trusted: a scanner that resolved every alias to `None` would make the
/// ratchet vacuous and stay green forever.
#[test]
fn the_edge_marker_scanner_is_not_vacuous() {
    let plain = "let sql = viewer.splice(\"SELECT 1 FROM claims c \
                 WHERE true /* {VISIBILITY:c} */\", 2);";
    let edges = "let sql = viewer.splice(\"SELECT 1 FROM edges e \
                 WHERE true /* {EDGE_VISIBILITY:e} */\", 2);";
    let mixed = "let sql = viewer.splice(\"SELECT 1 FROM evidence e JOIN edges ed \
                 ON ed.source_id = e.id /* {EDGE_VISIBILITY:ed} */ \
                 WHERE true /* {VISIBILITY:e} */\", 3);";

    let got = markers_with_their_tables(plain);
    assert_eq!(got.len(), 1);
    assert_eq!((got[0].2, got[0].3.as_deref()), (false, Some("claims")));

    let got = markers_with_their_tables(edges);
    assert_eq!(got.len(), 1);
    assert_eq!((got[0].2, got[0].3.as_deref()), (true, Some("edges")));

    // The collision that motivates the second spelling: `e` is `evidence` and
    // `ed` is `edges`, in ONE statement.
    let got = markers_with_their_tables(mixed);
    assert_eq!(got.len(), 2, "{got:?}");
    let by_alias: std::collections::HashMap<_, _> = got
        .iter()
        .map(|(_, a, is_edge, t)| (a.clone(), (*is_edge, t.clone())))
        .collect();
    assert_eq!(
        by_alias["ed"],
        (true, Some("edges".to_string())),
        "{by_alias:?}"
    );
    assert_eq!(
        by_alias["e"],
        (false, Some("evidence".to_string())),
        "{by_alias:?}"
    );

    // A SCHEMA-QUALIFIED table resolves to its bare name.
    //
    // Both directions are asserted because the qualifier broke both. The
    // second is the one that mattered: before the fix, `FROM public.edges e`
    // with the SINGLE-OWNER marker resolved to `public.edges`, missed the
    // `Some("edges")` arm, and read as compliance — so the qualified spelling
    // was a way to write the exact leak this file exists to refuse.
    let qualified_edge = "let sql = viewer.splice(\"SELECT 1 FROM public.edges e \
                          WHERE true /* {EDGE_VISIBILITY:e} */\", 2);";
    let got = markers_with_their_tables(qualified_edge);
    assert_eq!(got.len(), 1);
    assert_eq!(
        (got[0].2, got[0].3.as_deref()),
        (true, Some("edges")),
        "a schema-qualified edges read must resolve to `edges`, or the correct EDGE spelling is \
         reported as an error on a table that does not exist"
    );

    let qualified_plain = "let sql = viewer.splice(\"SELECT 1 FROM public.edges e \
                           WHERE true /* {VISIBILITY:e} */\", 2);";
    let got = markers_with_their_tables(qualified_plain);
    assert_eq!(got.len(), 1);
    assert_eq!(
        (got[0].2, got[0].3.as_deref()),
        (false, Some("edges")),
        "a schema-qualified edges read taking the SINGLE-OWNER predicate must still resolve to \
         `edges`, or the ratchet is evaded by writing `public.` in front of the table"
    );

    // A marker in a JOIN's `ON` clause, with a SECOND marker on the driving
    // table. `repos/privatization.rs` writes both shapes — a `LEFT JOIN`
    // predicate has to live in `ON`, because a `WHERE` on the right-hand table
    // would silently turn it back into an inner join — and this scanner's
    // `continue` paths are silent, so a marker it skipped would look exactly
    // like a marker it approved.
    let joined = "let sql = viewer.splice(\"SELECT 1 FROM public.edges e \
                  JOIN public.claims oc ON oc.id = e.target_id /* {VISIBILITY:oc} */ \
                  WHERE true /* {EDGE_VISIBILITY:e} */\", 2);";
    let got = markers_with_their_tables(joined);
    assert_eq!(
        got.len(),
        2,
        "BOTH markers must be seen. One skipped marker is one unfiltered read the lint \
         reports as compliant: {got:?}"
    );
    assert_eq!(
        (got[0].1.as_str(), got[0].2, got[0].3.as_deref()),
        ("oc", false, Some("claims")),
        "a marker in an ON clause must bind to the table the JOIN names: {got:?}"
    );
    assert_eq!(
        (got[1].1.as_str(), got[1].2, got[1].3.as_deref()),
        ("e", true, Some("edges")),
        "and the driving table's own marker must not be captured by the later JOIN: {got:?}"
    );
}

/// `(line, alias, is_edge_spelling, table_the_alias_names)` for every marker.
///
/// The statement window is bounded at the nearest preceding `.splice(`,
/// `sqlx::query`, or `format!` so a binding from an unrelated statement earlier
/// in the file cannot answer for this one. `None` means the scan could not
/// resolve the alias; unresolved aliases are ignored by the caller rather than
/// reported, because a false accusation here is worse than a miss the runtime
/// panic and `splice`'s own assertions already cover.
fn markers_with_their_tables(src: &str) -> Vec<(usize, String, bool, Option<String>)> {
    const ANCHORS: &[&str] = &[".splice(", "sqlx::query", "format!"];
    let mut out = Vec::new();
    let mut idx = 0usize;

    while let Some(rel) = src[idx..].find("VISIBILITY:") {
        let at = idx + rel;
        idx = at + "VISIBILITY:".len();

        // Distinguish `{EDGE_VISIBILITY:` from `{VISIBILITY:`; skip anything
        // that is neither (prose, constant names).
        let before = &src[..at];
        let is_edge = before.ends_with("{EDGE_") || before.ends_with("{{EDGE_");
        let is_plain = before.ends_with('{');
        if !is_edge && !is_plain {
            continue;
        }

        let Some(end) = src[idx..].find('}') else {
            continue;
        };
        let alias = src[idx..idx + end].trim().to_string();
        if alias.is_empty()
            || !alias
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        {
            continue;
        }

        let win_start = ANCHORS
            .iter()
            .filter_map(|a| before.rfind(a))
            .max()
            .unwrap_or(0);
        let window = &src[win_start..at];

        // Last `FROM <table> <alias>` / `JOIN <table> <alias>` in the window,
        // falling back to an unaliased `FROM <alias>` (the marker alias IS the
        // table name, e.g. `/* {EDGE_VISIBILITY:edges} */`).
        let table = last_binding(window, &alias);
        out.push((before.matches('\n').count() + 1, alias, is_edge, table));
    }
    out
}

fn last_binding(window: &str, alias: &str) -> Option<String> {
    let mut found: Option<String> = None;
    let words: Vec<&str> = window.split_whitespace().collect();
    for i in 0..words.len() {
        let kw = words[i].trim_start_matches(['(', ',']);
        if !kw.eq_ignore_ascii_case("FROM") && !kw.eq_ignore_ascii_case("JOIN") {
            continue;
        }
        let Some(tbl_raw) = words.get(i + 1) else {
            continue;
        };
        let tbl =
            tbl_raw.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '_');
        // STRIP THE SCHEMA QUALIFIER, AND WHY THIS IS NOT COSMETIC.
        //
        // `FROM public.edges e` resolved to the literal `public.edges`, which
        // equals neither `edges` nor any other table this scanner compares
        // against — so BOTH arms of the caller missed it. The
        // `edge_marker_on_a_non_edges_table` arm produced a false ACCUSATION
        // (measured: it reported `public.edges` as a table with "no
        // co_owner_group_id column", which is exactly backwards), and the arm
        // that matters for safety — an `edges` read taking the SINGLE-OWNER
        // predicate — silently passed, because `Some("public.edges")` does not
        // match `Some("edges")`. That direction is a fail-open: the qualified
        // spelling was a way to write the leak this test exists to catch and
        // have it read as compliance.
        //
        // The repo layer already schema-qualifies FUNCTIONS routinely
        // (`FROM public.epigraph_claim_tenancy_by_ids(...) cx` in `event.rs`
        // and `claim.rs`), so the qualified spelling is house style rather than
        // a hypothetical, and a qualified TABLE was one edit away.
        let tbl = tbl.rsplit('.').next().unwrap_or(tbl);
        if tbl.is_empty() {
            continue;
        }
        // Migration 450's definer returns `edges`' own tenancy columns, the
        // co-owner included, so its rows take the EDGE predicate too.
        let tbl = if tbl.starts_with("epigraph_edge_tenancy_by_ids") {
            "edges"
        } else {
            tbl
        };
        // `FROM edges` with no alias: the marker alias is the table itself.
        if tbl == alias {
            found = Some(tbl.to_string());
            continue;
        }
        let next = words
            .get(i + 2)
            .map(|w| w.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_'));
        let aliased = match next {
            Some(n) if n.eq_ignore_ascii_case("AS") => words
                .get(i + 3)
                .map(|w| w.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_')),
            other => other,
        };
        if aliased == Some(alias) {
            found = Some(tbl.to_string());
        }
    }
    found
}

// ── the per-call register (backlog ada8ee55) ────────────────────────────────

mod viewer_calls;

use viewer_calls::{Measured, Population, Surface};

/// The repo layer's database handles, for the per-call scanner: its pool,
/// connection, transaction and executor PARAMETERS (by type), and the
/// connections a body opens on them.
const REPOS: Surface = Surface {
    state_types: &[],
    pool_fields: &[],
    state_db_methods: &[],
    viewer_ctors: &["Viewer::resolve(", "Viewer::resolve_conn("],
    conn_ctors: &[],
    conn_closure_macros: &[],
    marker_spend: call_spends_viewer,
};

/// The per-call marker spend: the statement's live SQL (comments removed) puts
/// `visibility = 'public'` in predicate position. See
/// [`viewer_calls::predicate_spend`].
fn call_spends_viewer(region: &str) -> bool {
    let (_, live_sql) = spend_views(region);
    viewer_calls::predicate_spend(&live_sql)
}

/// Every database call in a viewer-taking repo fn that does not spend the
/// fn's viewer, as measured and reviewed on **2026-11-22** (backlog ada8ee55):
/// the per-call register `epigraph-api/tests/viewer_spend_lint.rs` keeps for
/// the routes, for the repo layer. [`every_viewer_taking_repo_fn_that_runs_sql_spends_the_viewer`]
/// passes a fn that spends its viewer ONCE; this names every other statement
/// and repo call in it, so a content read beside the spend cannot pass unseen.
///
/// Asserted as an exact multiset per fn. The comment above each entry is the
/// review, by reason class:
///
/// * **untenanted** — the table has no tenancy columns (`agents`,
///   `agent_keys`, `papers`, the `atlas_layout_*` tables, `claim_themes`,
///   `graph_cluster_runs`, the entity-type catalog), or the read is a definer
///   that applies its own audience; keyed on ids a viewed statement produced.
/// * **session** — a session or transaction setting (isolation level,
///   statement timeout, the HNSW scan settings): it reads no row.
/// * **write** — writes or locks a row, or reads inside the write's own
///   transaction a value it only compares. Write authority is the
///   `{WRITABLE}` predicate and the write registers.
/// * **stamped** — a `workflows` read on the caller's stamped connection,
///   where forced row security (migration 183) carries the tenancy, as the
///   fn's own doc states.
/// * **lifecycle** — the privatization plan's own rows, written or read for a
///   selection the caller's viewer produced.
/// * **privileged** — refuses unless the session is the privileged
///   maintenance session.
/// * **exempt** — the fn is in [`EXPECTED_EXEMPTIONS`], reviewed there.
///
/// No entry reads content into a response without the viewer: the review
/// found nothing to fix. Do not add an entry to make the build pass.
const REVIEWED_CALLS: &[(&str, &str, &[&str])] = &[
    // write, exempt: migration 371's link definer on the caller's stamped transaction and the
    // savepoint around it. untenanted: `author_key_refusal` reads one `agents` row and returns
    // only a refusal. The author record is read by `publicly_recorded_conn`, which is spliced.
    (
        "agent.rs",
        "link_conn",
        &[
            "Self::author_key_refusal",
            "sqlx::query(RELEASE).execute",
            "sqlx::query(ROLLBACK).execute",
            "sqlx::query(SAVEPOINT).execute",
            "sqlx::query_as(SELECT).fetch_one",
        ],
    ),
    // untenanted: the name matcher over `agents`, whose tiers migration 309's
    // `epigraph_agent_disclosure` (a definer that applies its own audience) gates on the
    // STAMPED session `find` reads on; the viewer reaches the cards and counts it calls next.
    ("agent_lookup.rs", "find", &["Self::match_ranked"]),
    // untenanted: the card rows (`agents`, the name gated by `named` and each detail by
    // `details`, both from migration 309's `epigraph_agent_disclosure` on the STAMPED session,
    // a definer that applies its own audience), `disclosed_roles` (the role-assignment
    // definer), `disclosed_attachments` (269's role-attachment definer, which decides on the
    // session in its body) and the operator humans' names through the one disclosure reader.
    // stamped: the identity links (migration 371) through their session-audienced definer.
    (
        "agent_lookup.rs",
        "cards_inner",
        &[
            "AgentDisclosureRepository::names",
            "IdentityLinks::read",
            "Self::disclosed_attachments",
            "Self::disclosed_roles",
            "sqlx::query_as(SELECT).fetch_all",
        ],
    ),
    // stamped: the identity links (migration 371) whose linked records' rows a human's card
    // counts, read through the session-audienced definer on the STAMPED connection; every
    // counted row is then spliced by the viewer.
    ("agent_lookup.rs", "counts", &["IdentityLinks::read"]),
    // untenanted: `atlas_layout_regions` and the region bundle rows; each is kept only where
    // `visible_themes` (spliced) admits a theme.
    (
        "atlas_layout.rs",
        "overview",
        &["Self::region_bundle_rows", "Self::region_rows"],
    ),
    // untenanted: `Self::run` reads the `atlas_layout_runs` row; the placement itself is
    // spliced.
    ("atlas_layout.rs", "placement_layout", &["Self::run"]),
    // session: the REPEATABLE READ setting; untenanted: the latest `graph_cluster_runs` row.
    // (The epoch read names the public row of `readable_set_epochs` in its own statement.)
    (
        "atlas_layout.rs",
        "read_public_inputs",
        &["ClusterRunRepository::latest", "sqlx::query(SET).execute"],
    ),
    // untenanted: region, link and theme-label rows of `atlas_layout_*` / `claim_themes`, for
    // regions and themes `visible_themes` admitted.
    (
        "atlas_layout.rs",
        "region_detail",
        &[
            "Self::region_link_rows",
            "Self::region_rows",
            "Self::theme_rows",
        ],
    ),
    // untenanted: `claim_themes` labels for the themes `visible_themes` admitted.
    ("atlas_layout.rs", "unplaced_themes", &["Self::theme_rows"]),
    // untenanted: `agents` display names, decided for the MAP's audience by migration
    // 309's explicit-audience core (a definer that applies its own audience; the builder's
    // privileged session is deliberately not the audience); the evidence labels are spliced.
    (
        "atlas_leaf.rs",
        "node_labels",
        &["AgentDisclosureRepository::names_for_audience"],
    ),
    // untenanted: which of the agent ids the spliced claim and edge reads produced exist in
    // `agents`.
    (
        "atlas_leaf.rs",
        "read_leaf_rows",
        &["sqlx::query_scalar(SELECT).fetch_all"],
    ),
    // session: `fix_repeatable_read` sets and checks the isolation level.
    (
        "atlas_map.rs",
        "begin_build_snapshot",
        &["Self::fix_repeatable_read"],
    ),
    // session: the `SET LOCAL`-scoped `statement_timeout` (`set_config(.., true)`) that
    // bounds the viewer-spliced co-owned edge read after it; it reads no row.
    (
        "atlas_serve.rs",
        "read_co_owned_leaf_edges",
        &["sqlx::query(SELECT).execute"],
    ),
    // untenanted: the operator binding at a time (`epigraph_operator_bound_at`), `agents`
    // display names, and the prompt snapshot definer (which applies its own audience), all
    // keyed on agents the viewed ingest read returned; and whether the stamped session is
    // privileged (reads no table), which gates the `replaces` note.
    (
        "authored_by.rs",
        "for_claim",
        &[
            "AgentDisclosureRepository::names",
            "AgentDisclosureRepository::session_is_privileged",
            "Self::bound_at",
            "Self::snapshot_at",
        ],
    ),
    // untenanted: as `for_claim`.
    (
        "authored_by.rs",
        "for_paper_ingests",
        &[
            "AgentDisclosureRepository::names",
            "Self::bound_at",
            "Self::recorded_ingests",
            "Self::snapshot_at",
        ],
    ),
    // write: the advisory lock on (claim, challenger), which reads no row; the open-challenge
    // probe after it takes the viewer.
    (
        "challenge.rs",
        "open_duplicate_of",
        &["sqlx::query(SELECT).execute"],
    ),
    // write: the lock a withdrawal takes before the row it updates (migration 471). The
    // definer locks, and says, nothing for a challenge the stamped session cannot read.
    (
        "challenge.rs",
        "withdraw_as_challenger",
        &["sqlx::query(SELECT).execute"],
    ),
    // session: the per-claim link lock on the writer's own transaction, a key and nothing read;
    // the claims it is taken on are the caller's source, or ids a viewer-spliced read returned.
    (
        "candidate_state.rs",
        "edge_wire_blocked",
        &["EdgeRepository::lock_link_endpoints_shared"],
    ),
    // session: as `edge_wire_blocked` (above).
    (
        "candidate_state.rs",
        "lock_claims_for_commit",
        &[
            "EdgeRepository::lock_link_endpoint_for_repoint",
            "Self::lock_pairs_of",
        ],
    ),
    // session: as `edge_wire_blocked` (above).
    (
        "candidate_state.rs",
        "lock_edges_for_commit",
        &[
            "EdgeRepository::lock_link_endpoints_shared",
            "Self::lock_pairs_of",
        ],
    ),
    // write: the viewer's spliced probe found the row; `refuse_waiting_claim` asks one boolean
    // about that id, and refuses the write when it is a candidate waiting for review.
    (
        "claim.rs",
        "find_by_content_hash_and_agent",
        &["Self::refuse_waiting_claim"],
    ),
    (
        "claim.rs",
        "find_current_by_content_hash_and_owner",
        &["Self::refuse_waiting_claim"],
    ),
    // write: the advisory lock on (content hash, agent) and the strict insert; the existing-row
    // probe takes the viewer.
    (
        "claim.rs",
        "create_or_get_serialized",
        &["Self::create_strict_signed", "Self::lock_claim_create"],
    ),
    // exempt: a corpus-wide maintenance enumerator in EXPECTED_EXEMPTIONS.
    (
        "claim.rs",
        "find_claims_needing_embeddings",
        &["sqlx::query_as(dynamic).fetch_all"],
    ),
    // exempt: a corpus-wide maintenance enumerator in EXPECTED_EXEMPTIONS.
    (
        "claim.rs",
        "claims_held_for_sealing",
        &["sqlx::query_as(dynamic).fetch_all"],
    ),
    // exempt: a corpus-wide maintenance enumerator in EXPECTED_EXEMPTIONS.
    (
        "claim_embedding.rs",
        "find_claims_missing",
        &["sqlx::query_as(dynamic).fetch_all"],
    ),
    // no table: `EdgeRepository::db_now` (`SELECT now()`, the database clock `retired_at`
    // compares each expanded edge's `valid_to` with). The edges are read through the viewer.
    (
        "claim.rs",
        "graph_expand_seeds_since_conn",
        &["EdgeRepository::db_now"],
    ),
    // write: the un-mark's locks on the workflows and claims at the ends of the links it may
    // move, of claims the viewer's spliced reads named; it returns nothing.
    (
        "claim.rs",
        "lock_rows_of_the_mark",
        &["EdgeRepository::lock_claims_of_unmark_conn"],
    ),
    // session: as `edge_wire_blocked` (above): on the head its caller's spliced read admitted
    // and on the waiting claims its own spliced read returned.
    (
        "claim.rs",
        "lock_links_moved_onto",
        &[
            "EdgeRepository::lock_link_endpoint_for_repoint",
            "EdgeRepository::lock_link_endpoints_shared",
            "EdgeRepository::try_lock_link_endpoint",
        ],
    ),
    // write: the locks of the move below on the superseded claim, the chain that its spliced
    // walk admitted and the claims and workflows at the ends of their links; the chain is
    // read again under them, and the locks return nothing.
    (
        "claim.rs",
        "lock_move_onto",
        &[
            "EdgeRepository::lock_claims_of_unmark_conn",
            "lock_repoint_destination",
        ],
    ),
    // privileged: refuses unless the session is the privileged maintenance session, then
    // re-points the superseded claim's edges to the head of the chain the spliced read admitted.
    (
        "claim.rs",
        "migrate_superseded_edges_to_head_conn",
        &["migrate_superseded_edges", "require_privileged_session"],
    ),
    // session: as `search_by_embedding_scoped_in_space` (below): the novelty gate's kNN (backlog
    // b00aa40e).
    (
        "claim.rs",
        "nearest_by_embedding",
        &[
            "?.fetch_all",
            "?.fetch_all",
            "begin_exact_vector_scan",
            "begin_iterative_hnsw",
        ],
    ),
    // session: `begin_iterative_hnsw` / `begin_exact_vector_scan` open the transaction and set
    // the vector scan (`repos/vector_scan.rs`); the two `?.fetch_all` are `build!()` runs of the
    // viewer-spliced `sql`, which binds `viewer.group_bind()` inside the macro (the scanner does
    // not see through it): the iterative scan, then the exact retry of a short dense leg.
    (
        "claim.rs",
        "search_by_embedding_scoped_in_space",
        &[
            "?.fetch_all",
            "?.fetch_all",
            "begin_exact_vector_scan",
            "begin_iterative_hnsw",
        ],
    ),
    // session: as `search_by_embedding_scoped_in_space`.
    (
        "claim.rs",
        "search_by_embedding_from",
        &[
            "?.fetch_all",
            "?.fetch_all",
            "begin_exact_vector_scan",
            "begin_iterative_hnsw",
        ],
    ),
    // session: as `search_by_embedding_scoped_in_space`.
    (
        "claim.rs",
        "search_hybrid_page_in_space_conn",
        &[
            "?.fetch_all",
            "?.fetch_all",
            "begin_exact_vector_scan",
            "begin_iterative_hnsw",
        ],
    ),
    // session: as `search_by_embedding_scoped_in_space`, plus a third `build!()` run of the same spliced
    // `sql` on the caller's connection for the unranked path (`semantic_search_flat` delegates
    // here).
    (
        "claim.rs",
        "semantic_search_flat_on",
        &[
            "?.fetch_all",
            "?.fetch_all",
            "?.fetch_all",
            "begin_exact_vector_scan",
            "begin_iterative_hnsw",
        ],
    ),
    // write: the `FOR UPDATE` row lock before the backfill's `{WRITABLE}` update; it returns
    // nothing.
    (
        "claim.rs",
        "store_backfilled_embedding",
        &["sqlx::query(SELECT).fetch_optional"],
    ),
    // write: the `FOR UPDATE` row lock before the `{WRITABLE}` update; it returns nothing.
    (
        "claim.rs",
        "store_embedding_if_unsealed",
        &["sqlx::query(SELECT).fetch_optional"],
    ),
    // write: the same `FOR UPDATE` row lock before the `{WRITABLE}` update that also
    // requires `embedding IS NULL` (backlog 1b83b2a1); it returns nothing.
    (
        "claim.rs",
        "store_embedding_if_unsealed_and_missing",
        &["sqlx::query(SELECT).fetch_optional"],
    ),
    // privileged: refuses unless the session is the privileged maintenance session, then
    // reverses the recorded repair; the declared edges it moved back are settled through
    // the viewer (`settle_moved_edges`).
    (
        "claim.rs",
        "reverse_marked_duplicate_conn",
        &["require_privileged_session", "reverse_marked_duplicate"],
    ),
    // privileged: the same, for the mark the viewed un-mark just undid.
    (
        "claim.rs",
        "unmark_duplicate_with_reversal_conn",
        &["require_privileged_session", "reverse_marked_duplicate"],
    ),
    // write: classifies an `{WRITABLE}` update that matched no row (the claim is
    // sealed, or not); it answers a refusal, never the row.
    ("claim.rs", "merge_properties", &["refuse_sealed_edit_conn"]),
    // exempt: corpus-wide maintenance, in EXPECTED_EXEMPTIONS.
    (
        "claim_theme.rs",
        "assign_unthemed_batch",
        &["sqlx::query(dynamic).fetch_all"],
    ),
    // session: `begin_iterative_hnsw` / `begin_exact_vector_scan` open the transaction and set
    // the vector scan; the two `?.fetch_all` are `build!()` runs of the viewer-spliced `sql`
    // (the macro binds `viewer.group_bind()`), the iterative scan and its exact retry.
    (
        "claim_theme.rs",
        "claims_in_themes_at_dim_since",
        &[
            "?.fetch_all",
            "?.fetch_all",
            "begin_exact_vector_scan",
            "begin_iterative_hnsw",
        ],
    ),
    // session: as `claims_in_themes_at_dim_since` (`fetch_one`).
    (
        "claim_theme.rs",
        "nearest_theme_coverage_since",
        &[
            "?.fetch_one",
            "?.fetch_one",
            "begin_exact_vector_scan",
            "begin_iterative_hnsw",
        ],
    ),
    // session: `begin_batch_conn` touches no table; it sets the two `SET LOCAL` timeouts and
    // takes the global privatization batch lock ('epigraph.privatization'), so a settle never
    // runs beside a batch (its CONN_WITHOUT_VIEWER row).
    // privileged: `seal_emptied_themes` refuses a session that is not privileged, and lists
    // unfiltered on purpose (its CONN_WITHOUT_VIEWER row). untenanted: the re-seed and the
    // delete write `claim_themes` only, on the ids that listing returned; the re-seed averages
    // every member's embedding, as `recompute_centroids` does. The one `claims` write
    // spends the viewer through `{WRITABLE:c}`.
    (
        "claim_theme.rs",
        "settle_seal_emptied_themes",
        &[
            "PrivatizationRepository::begin_batch_conn",
            "Self::seal_emptied_themes",
            "sqlx::query_scalar(DELETE).fetch_all",
            "sqlx::query_scalar(UPDATE).fetch_all",
        ],
    ),
    // untenanted: the latest `graph_cluster_runs` row, after the claim was read through the
    // viewer.
    ("cluster_run.rs", "claim_placement", &["Self::latest"]),
    // exempt: corpus cardinality over `agents`, in EXPECTED_EXEMPTIONS.
    (
        "corpus_stats.rs",
        "agent_count",
        &["sqlx::query_as(dynamic).fetch_one"],
    ),
    // untenanted: the signer's `agent_keys` and `agents.public_key`, for an edge read through
    // the viewer.
    ("edge_signature.rs", "verify_conn", &["signer_keys_conn"]),
    // untenanted: the same read, for a revision read through the viewer (backlog 4e639884).
    ("run.rs", "revisions_conn", &["signer_keys_conn"]),
    // untenanted: `untenanted_entity_types`, a catalog read of the entity-type registry.
    ("ego.rs", "edges", &["Self::untenanted_entity_types"]),
    // untenanted: `agents` display names; the claim, evidence, trace and (since migration 246
    // gave `papers` tenancy) paper reads are spliced.
    // untenanted / stamped: the agent nodes' names through migration 309's
    // disclosure on the caller's stamped connection (a definer that applies
    // its own audience).
    ("ego.rs", "hydrate", &["AgentDisclosureRepository::names"]),
    // untenanted: `Self::list` reads the space registry. exempt: the audit's counts, in
    // EXPECTED_EXEMPTIONS.
    (
        "embedding_space.rs",
        "audit",
        &[
            "Self::list",
            "sqlx::query_as(dynamic).fetch_one",
            "sqlx::query_scalar(SELECT).fetch_one",
            "sqlx::query_scalar(SELECT).fetch_one",
        ],
    ),
    // untenanted: `events` has no tenancy columns, and `log_bounds` returns log positions (the
    // horizon, the newest `written_xact` below it, the end of the scan budget), never an event's
    // id, type, actor or payload. What a caller can still learn about hidden events from them is
    // in its CONN_WITHOUT_VIEWER entry. The page's events come from `fetch`, which splices the
    // viewer.
    ("event.rs", "list_after", &["Self::log_bounds"]),
    // exempt: a write path in EXPECTED_EXEMPTIONS.
    ("evidence.rs", "delete", &["sqlx::query!(WITH).fetch_one"]),
    // write: the evidence insert, its tenancy dedup probe and its link edge, all for a parent
    // the spliced read admitted (public only).
    (
        "evidence.rs",
        "record_derivation_conn",
        &[
            "Self::link_to_claims_signed_conn",
            "Self::same_tenancy_duplicate",
            "sqlx::query_scalar(INSERT).fetch_one",
        ],
    ),
    // session: as `claim.rs::search_by_embedding_scoped_in_space`: the evidence kNN behind
    // `GET /api/v1/search/evidence` (backlogs b00aa40e, 28b79b1e).
    (
        "evidence.rs",
        "search_by_embedding",
        &[
            "?.fetch_all",
            "?.fetch_all",
            "begin_exact_vector_scan",
            "begin_iterative_hnsw",
        ],
    ),
    // session: as `claim.rs::search_by_embedding_scoped_in_space`: the figure-evidence kNN behind the
    // image query route (backlog c5f3bf83). The two `?.fetch_all` are `build!()` runs of the
    // viewer-spliced `sql` (`{VISIBILITY:c}` and `{VISIBILITY:e}`, `viewer.group_bind()` bound
    // inside the macro); the scan helpers are named by path here, hence the `vector_scan::` prefix.
    (
        "evidence.rs",
        "search_figure_claims_by_embedding",
        &[
            "?.fetch_all",
            "?.fetch_all",
            "vector_scan::begin_exact_vector_scan",
            "vector_scan::begin_iterative_hnsw",
        ],
    ),
    // The same read over one space of `evidence_embeddings` (449): both `?.fetch_all` run the
    // spliced `sql` (`{VISIBILITY:c}`, `{VISIBILITY:e}`, `{VISIBILITY:v}`).
    (
        "evidence.rs",
        "search_figure_claims_in_space",
        &[
            "?.fetch_all",
            "?.fetch_all",
            "begin_exact_vector_scan",
            "begin_iterative_hnsw",
        ],
    ),
    // write: the `FOR UPDATE` row lock before the `{WRITABLE}` update; it returns nothing.
    (
        "evidence.rs",
        "store_embedding_as",
        &["sqlx::query(SELECT).fetch_optional"],
    ),
    // write: the same lock before the per-space store's `{WRITABLE}` INSERT.
    (
        "evidence.rs",
        "store_embedding_in_space_as",
        &["sqlx::query(SELECT).fetch_optional"],
    ),
    // write: the claim's `FOR SHARE` and the row's `FOR UPDATE` locks before the `{WRITABLE}`
    // update; they return nothing.
    (
        "evidence.rs",
        "store_restored_embedding",
        &[
            "sqlx::query(SELECT).fetch_optional",
            "sqlx::query(SELECT).fetch_optional",
        ],
    ),
    // write: the previous content hash, read inside the write's own transaction and only
    // compared; and the tenancy dedup probe after the `{WRITABLE}` update.
    (
        "evidence.rs",
        "update_raw_content",
        &[
            "Self::same_tenancy_duplicate",
            "sqlx::query_scalar(SELECT).fetch_optional",
        ],
    ),
    // write (backlog 16f30831, K9 import), all on the caller's stamped
    // transaction: whether the session may write in the declared owner group
    // (it reads the stamp, no table); the transaction-scoped advisory lock that
    // serializes one identity's imports (`lock_identity`); the read of its current holder in
    // the declared owner group, the check for a retired record of the same
    // content (423's row policy and claims' row security hide what the session
    // cannot read) and the read-back of the claim just written, each only
    // compared to decide the import; and the two writes, whose WITH CHECK
    // judges the stamp. The declaration itself (`declare_conn`) is spliced,
    // after a row lock on the import's own claims (`lock_claims`); an update that
    // matched no row is classified, sealed or not, and answers a refusal only.
    (
        "external_identity.rs",
        "declare_conn",
        &["lock_claims", "refuse_sealed_edit_conn"],
    ),
    (
        "external_identity.rs",
        "import_claim_conn",
        &[
            "ClaimRepository::create_signed_reporting_conn",
            "ClaimRepository::supersede_act_conn",
            "GroupMembershipRepository::session_admits_group_write_conn",
            "lock_claims",
            "lock_identity",
            "sqlx::query_as(dynamic).fetch_optional",
            "sqlx::query_as(dynamic).fetch_optional",
            "sqlx::query_scalar(dynamic).fetch_one",
            "sqlx::query_scalar(dynamic).fetch_optional",
        ],
    ),
    // write: classifies an `{WRITABLE}` update that matched no row (the claim is
    // sealed, or not); it answers a refusal, never the row.
    (
        "hypothesis.rs",
        "mark_promoted_conn",
        &["refuse_sealed_edit_conn"],
    ),
    // write: classifies an `{WRITABLE}` update that matched no row (the claim is
    // sealed, or not); it answers a refusal, never the row.
    (
        "hypothesis.rs",
        "set_voi_score_conn",
        &["refuse_sealed_edit_conn"],
    ),
    // write (backlog 16f30831, K9 import), as above, after a spliced read of
    // both ends: the lock, the identity's records in the declared owner group,
    // the edge writers' dedup probe between those ends, the retraction of the
    // edge the import replaces with its belief inputs, the insert, and the
    // read-back of the written edge's owner group.
    (
        "external_identity.rs",
        "import_edge_conn",
        &[
            "EdgeRepository::create_if_not_exists_signed_conn",
            "EdgeRepository::create_symmetric_if_absent_row_signed_conn",
            "EdgeRepository::retract_by_id",
            "EdgeRepository::withdraw_edge_bbas_conn",
            "lock_identity",
            "lock_link_endpoints",
            "sqlx::query_as(dynamic).fetch_all",
            "sqlx::query_as(dynamic).fetch_optional",
            "sqlx::query_scalar(dynamic).fetch_optional",
        ],
    ),
    // write (backlog 16f30831, K9 import), as above: the lock, the identity's
    // current holder in the declared owner group, the paper of the declared
    // scope and its compared fields, and the get-or-create, whose row security
    // judges the stamp. The check before a fill is spliced on the viewer's
    // writable set.
    (
        "external_identity.rs",
        "import_paper_conn",
        &[
            "PaperRepository::find_in_scope",
            "PaperRepository::find_in_scope_ignoring_case",
            "PaperRepository::get_or_create_declaring",
            "PaperRepository::get_or_create_stored",
            "lock_identity",
            "paper_fields",
            "paper_fields",
            "sqlx::query_as(dynamic).fetch_optional",
        ],
    ),
    // write: the importer's own re-assertion of a public claim it was just
    // answered with, after a spliced probe for the same record; migration 438
    // admits the edge only from the stamped principal.
    (
        "external_identity.rs",
        "record_reassertion",
        &["EdgeRepository::create_signed_conn"],
    ),
    // exempt: the dedup probe of a belief entry's write, in EXPECTED_EXEMPTIONS; the target's
    // lock spends the viewer.
    (
        "link_repeat.rs",
        "counted_repeat_locked_conn",
        &[
            "lock_pairs",
            "sqlx::query_as(dynamic).fetch_optional",
            "sqlx::query_scalar(dynamic).fetch_optional",
        ],
    ),
    // exempt: a corpus-wide enumerator in EXPECTED_EXEMPTIONS.
    (
        "mass_function.rs",
        "list_claim_ids",
        &["sqlx::query_scalar(dynamic).fetch_all"],
    ),
    // lifecycle: writes the follow-up plan and freezes its items, from a selection the caller's
    // viewer produced.
    (
        "privatization.rs",
        "create_followup_drift_plan_conn",
        &["Self::create_previewed_plan", "freeze_into"],
    ),
    // lifecycle: the `claim_versions` of the claims the spliced head read returned, and their
    // evidence under the seal's own owner predicate.
    (
        "privatization.rs",
        "seal_manifest_page_conn",
        &["Self::seal_manifest_items_conn"],
    ),
    // session: the statement-timeout save, set and restore around the spliced selection.
    (
        "privatization.rs",
        "select",
        &[
            "pool::apply_statement_timeout",
            "pool::read_statement_timeout",
            "pool::restore_statement_timeout",
        ],
    ),
    // write: the publisher's own unpublished run, cleared in the transaction that publishes it, for
    // the claims `claim_encryption` holds, whoever asks. It returns nothing to the caller. The
    // counter read before it takes the viewer.
    (
        "seal_map_rows.rs",
        "clear_atlas_run_since_conn",
        &["Self::clear_atlas_runs"],
    ),
    // exempt: a write path in EXPECTED_EXEMPTIONS.
    (
        "semantic_link.rs",
        "retract",
        &["sqlx::query_as(WITH).fetch_one"],
    ),
    // session: the `set_config(.., true)` time bound of the viewer-spliced look-up of
    // people after it, as `atlas_serve.rs::read_co_owned_leaf_edges`; it reads no row.
    (
        "sources.rs",
        "name_people",
        &["sqlx::query(SELECT).execute"],
    ),
    // session: as `privatization.rs::select`.
    (
        "sources.rs",
        "page_bounded",
        &[
            "pool::apply_statement_timeout",
            "pool::read_statement_timeout",
            "pool::restore_statement_timeout",
        ],
    ),
    // exempt: corpus cardinality, in EXPECTED_EXEMPTIONS.
    (
        "triple.rs",
        "index_counts",
        &["sqlx::query!(dynamic).fetch_one"],
    ),
    // stamped: the `workflows` row, on the viewer's stamped connection under the table's forced
    // row security (migration 183), as the fn's doc states; the edges and claims are spliced.
    (
        "workflow.rs",
        "frozen_plan",
        &["sqlx::query_as(SELECT).fetch_optional"],
    ),
    // untenanted (a definer that applies its own audience): migration 259's
    // `epigraph_plan_step_skeleton(workflow, visible)` reads the plan's `executes` edges and
    // `step_follows` pairs unfiltered and masks every claim not in `visible` to a per-result
    // token; `visible` is the step ids the fn's viewer-spliced statement produced, so no
    // hidden claim id or content leaves the database (backlog a1474e22).
    (
        "workflow.rs",
        "plan_step_claim_ids",
        &["Self::plan_step_skeleton"],
    ),
    // write: migration 237's two definers, `epigraph_workflow_lock_readable` (locks the
    // `workflows` row only if the session reads it, 183's read predicate restated) and
    // `epigraph_workflow_record_outcome` (writes only the four counters of that locked row);
    // the outcome-report read between them is spliced.
    (
        "workflow.rs",
        "record_hierarchical_outcome",
        &[
            "sqlx::query_scalar(SELECT).fetch_one",
            "sqlx::query_scalar(SELECT).fetch_one",
        ],
    ),
    // stamped: the `workflows` lineage lookups (max generation, root) on the caller's
    // connection under forced row security; the steps are then resolved with the viewer.
    (
        "workflow.rs",
        "resolve_step_claim_conn",
        &[
            "Self::find_root_by_canonical",
            "Self::max_generation_by_canonical",
        ],
    ),
    // session: as `claim.rs::search_by_embedding_scoped_in_space`, on the IVFFlat goal index:
    // `begin_iterative_ivfflat` / `begin_exact_vector_scan` open the transaction and set the
    // vector scan; the two `?.fetch_all` are `build!()` runs of the viewer-spliced `sql`
    // (backlog b00aa40e).
    (
        "workflow.rs",
        "search_by_goal_embedding_since",
        &[
            "?.fetch_all",
            "?.fetch_all",
            "begin_exact_vector_scan",
            "begin_iterative_ivfflat",
        ],
    ),
    // session: as `search_by_goal_embedding_since` (above): MCP `find_workflow`'s hierarchical
    // leg (backlog b00aa40e).
    (
        "workflow.rs",
        "search_hierarchical_by_embedding_scored",
        &[
            "?.fetch_all",
            "?.fetch_all",
            "begin_exact_vector_scan",
            "begin_iterative_ivfflat",
        ],
    ),
    // session: `begin_bounded_scan` opens the transaction and sets its timeout; the one read
    // after it is the viewer-spliced `sql`. The store-time goal match (backlog b8dfc935).
    (
        "workflow.rs",
        "goal_match_candidates",
        &["begin_bounded_scan"],
    ),
    // session: `begin_bounded_scan` opens the transaction and sets its timeout; the one read
    // after it is the viewer-spliced `sql`.
    (
        "workflow.rs",
        "search_hierarchical_by_thesis_in_space",
        &["begin_bounded_scan"],
    ),
];

fn measure_repos() -> (Measured, usize, usize, Population) {
    let mut out = Measured::new();
    let mut pop = Population::new();
    let (mut n_fns, mut n_calls) = (0, 0);
    for (file, src) in repo_files() {
        let (f, c) = viewer_calls::measure_source(&file, &src, &REPOS, &mut out, &mut pop);
        n_fns += f;
        n_calls += c;
    }
    (out, n_fns, n_calls, pop)
}

/// In a repo fn that takes a `&Viewer`, every database call whose arguments
/// and statement do not spend that viewer is named in [`REVIEWED_CALLS`]
/// (backlog ada8ee55). See the register's doc for the reason classes and
/// `viewer_calls/mod.rs` for what the scanner counts.
#[test]
fn every_unviewed_database_call_in_a_viewer_repo_fn_is_reviewed() {
    let (measured, _, _, _) = measure_repos();
    let report = viewer_calls::drift(&measured, &viewer_calls::register(REVIEWED_CALLS));
    assert!(
        report.is_empty(),
        "viewer-taking repo fns' unviewed database calls drifted from REVIEWED_CALLS.\n\
         A NEW call is a statement or repo call in a fn that holds a viewer, with neither \
         the viewer in its arguments nor a spend marker in its statement: give it the \
         viewer, or read it and register it with a reason class. A GONE call must be \
         removed from REVIEWED_CALLS.\n{report}"
    );
}

/// The population is the repo layer's viewer surface, not a corner of it. A
/// scanner that stopped recognising fns or calls would pass the exact-set test
/// above with an empty register.
#[test]
fn the_per_call_scanner_sees_the_whole_repo_viewer_surface() {
    let (measured, fns, calls, pop) = measure_repos();
    eprintln!(
        "population: {fns} viewer-taking repo fns, {calls} database calls, {} with an \
         unviewed call, {} unviewed calls",
        measured.len(),
        measured.values().map(Vec::len).sum::<usize>()
    );
    for (file, f) in [
        // A generic executor bound in a `where` clause.
        ("conflict_density.rs", "high_conflict_claims"),
        // A `sqlx::Acquire` parameter.
        ("evidence.rs", "update_raw_content"),
        // A `&mut ScopedRead` parameter.
        ("authored_by.rs", "for_claim"),
        // A `&mut PgConnection` parameter.
        ("ego.rs", "hydrate"),
    ] {
        assert!(
            pop.contains(&(file.to_string(), f.to_string())),
            "{file}::{f} takes a `&Viewer` and must be in the measured population"
        );
    }
    // Floors about 2% under the measurement: a scanner regression that drops
    // fns with no unviewed call (which the register cannot see) fails here.
    // Removing real repo code can trip them too; re-measure and lower them in
    // the same change, with the new numbers.
    assert!(
        fns >= 447,
        "found {fns} viewer-taking repo fns; measured 456 on 2026-11-22"
    );
    assert!(
        calls >= 570,
        "found {calls} database calls in them; measured 582 on 2026-11-22"
    );
}

/// A real repo fn whose statement is made unviewed by a one-word edit is
/// reported: the scanner reads the tree's own executor-in-`where` shape, not
/// only the synthetic fixtures below.
#[test]
fn the_per_call_scanner_reports_a_real_fn_whose_splice_is_removed() {
    let src = std::fs::read_to_string(repos_dir().join("conflict_density.rs"))
        .expect("read conflict_density.rs");
    let mut clean = Measured::new();
    viewer_calls::measure_source(
        "conflict_density.rs",
        &src,
        &REPOS,
        &mut clean,
        &mut Population::new(),
    );
    let key = (
        "conflict_density.rs".to_string(),
        "high_conflict_claims".to_string(),
    );
    assert!(
        !clean.contains_key(&key),
        "high_conflict_claims splices its one statement: {:?}",
        clean.get(&key)
    );
    let at = src
        .find("pub async fn high_conflict_claims")
        .expect("the fn is in the file");
    let splice = at
        + src[at..]
            .find("viewer.splice(")
            .expect("its statement is spliced");
    let mutated = format!(
        "{}String::from({}",
        &src[..splice],
        &src[splice + "viewer.splice(".len()..]
    );
    let mut broken = Measured::new();
    viewer_calls::measure_source(
        "conflict_density.rs",
        &mutated,
        &REPOS,
        &mut broken,
        &mut Population::new(),
    );
    assert_eq!(
        broken.get(&key).cloned().unwrap_or_default(),
        vec!["sqlx::query_as(SELECT).fetch_all".to_string()],
        "the same statement with its splice removed is unviewed"
    );
}

fn repo_unviewed(src: &str) -> Measured {
    let mut out = Measured::new();
    viewer_calls::measure_source("fixture.rs", src, &REPOS, &mut out, &mut Population::new());
    out
}

fn repo_labels(m: &Measured, f: &str) -> Vec<String> {
    m.get(&("fixture.rs".to_string(), f.to_string()))
        .cloned()
        .unwrap_or_default()
}

/// The defect this register exists for, which the fn-level check above cannot
/// see: a viewer spent on one statement while the content read beside it runs
/// without it.
#[test]
fn the_per_call_register_sees_a_viewer_spent_on_the_wrong_statement() {
    let src = r##"
pub async fn content_beside_a_count(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    id: Uuid,
) -> Result<String, DbError> {
    let sql = viewer.splice("SELECT count(*) FROM claims c WHERE true /* {VISIBILITY:c} */", 1);
    let mut q = sqlx::query_scalar::<_, i64>(&sql);
    if let Some(g) = viewer.group_bind() {
        q = q.bind(g);
    }
    let _n = q.fetch_one(&mut *conn).await?;
    let content: String = sqlx::query_scalar("SELECT content FROM claims WHERE id = $1")
        .bind(id)
        .fetch_one(&mut *conn)
        .await?;
    Ok(content)
}
"##;
    assert!(
        unspent_offenders(&viewer_taking_fns_in("fixture.rs", src)).is_empty(),
        "the fn-level check passes this fn: it spends its viewer once"
    );
    assert_eq!(
        repo_labels(&repo_unviewed(src), "content_beside_a_count"),
        vec!["sqlx::query_scalar(SELECT).fetch_one"],
        "the per-call scan reports exactly the unviewed content read"
    );
}

/// The repo layer's handle and spend shapes.
#[test]
fn the_per_call_scanner_reads_the_repo_layer_shapes() {
    let src = r##"
pub async fn where_executor<'e, E>(executor: E, viewer: &'e Viewer) -> R
where
    E: sqlx::PgExecutor<'e>,
{
    Ok(sqlx::query_scalar("SELECT content FROM claims").fetch_all(executor).await?)
}

pub async fn impl_executor(executor: impl sqlx::PgExecutor<'_>, viewer: &Viewer) -> R {
    Ok(sqlx::query("DELETE FROM claims").execute(executor).await?)
}

pub async fn bind_is_not_a_spend(conn: &mut PgConnection, viewer: &Viewer) -> R {
    Ok(sqlx::query_scalar("SELECT content FROM claims c WHERE c.owner_group_id = ANY($1)")
        .bind(viewer.group_bind())
        .fetch_all(&mut *conn)
        .await?)
}

pub async fn macro_three_bind(conn: &mut PgConnection, viewer: &Viewer) -> R {
    let rows = sqlx::query_scalar!(
        "SELECT c.content FROM claims c WHERE ($1::bool OR c.visibility = 'public' OR c.owner_group_id = ANY($2::uuid[]))",
        viewer.bypass_bind(),
        &viewer.group_bind().unwrap_or(&[])
    )
    .fetch_all(&mut *conn)
    .await?;
    let bare = sqlx::query_scalar!("SELECT c.content FROM claims c", )
        .fetch_all(&mut *conn)
        .await?;
    Ok((rows, bare))
}

pub async fn helpers_and_transactions(pool: &PgPool, viewer: &Viewer, id: Uuid) -> R {
    let mut tx = pool.begin().await?;
    let a = Self::get_as(&mut tx, viewer, id).await?;
    let b = Self::get_raw(&mut tx, id).await?;
    let mut rows = sqlx::query_scalar(&viewer.splice("SELECT 1 /* {VISIBILITY:c} */", 1))
        .fetch_all(&mut *tx)
        .await?;
    rows.push(Vec::with_capacity(rows.len()));
    tracing::debug!(?tx, "not a statement");
    drop(tx);
    Ok((a, b, rows))
}
"##;
    let m = repo_unviewed(src);
    assert_eq!(
        repo_labels(&m, "where_executor"),
        vec!["sqlx::query_scalar(SELECT).fetch_all"],
        "a generic executor bound in a `where` clause is a database handle, and a \
         lifetime on the viewer's reference does not hide the viewer parameter"
    );
    assert_eq!(
        repo_labels(&m, "impl_executor"),
        vec!["sqlx::query(DELETE).execute"],
        "an `impl PgExecutor` parameter is a database handle"
    );
    assert_eq!(
        repo_labels(&m, "bind_is_not_a_spend"),
        vec!["sqlx::query_scalar(SELECT).fetch_all"],
        "binding the group array proves a parameter was supplied, not that the SQL \
         reads it: it is not a spend"
    );
    assert_eq!(
        repo_labels(&m, "macro_three_bind"),
        vec!["sqlx::query_scalar!(SELECT).fetch_all"],
        "a `query!` macro is viewed by the three-bind predicate in its literal, and the \
         same macro without it is not"
    );
    assert_eq!(
        repo_labels(&m, "helpers_and_transactions"),
        vec!["Self::get_raw"],
        "a call on a transaction opened from the pool is measured; the open itself, a \
         drop, a logging macro and the result of a statement bound `let mut` are not \
         calls"
    );
}

/// The per-call marker counts `visibility = 'public'` only where it filters
/// rows (after `AND`, `OR`, `WHERE` or `ON`), and `.splice(` only on one of the
/// fn's own viewers. The fn-level check counts both anywhere, which is right
/// for "does this fn spend its viewer at all" and wrong for one statement.
#[test]
fn the_per_call_marker_counts_only_a_filtering_predicate() {
    let src = r##"
pub async fn projected(conn: &mut PgConnection, viewer: &Viewer, id: Uuid) -> R {
    let _ = viewer;
    sqlx::query_as("SELECT c.content, c.visibility = 'public' FROM claims c WHERE c.id = $1")
        .bind(id)
        .fetch_one(&mut *conn)
        .await
}

pub async fn ordered(conn: &mut PgConnection, viewer: &Viewer) -> R {
    let _ = viewer;
    sqlx::query_scalar("SELECT c.content FROM claims c ORDER BY c.visibility = 'public' DESC")
        .fetch_all(&mut *conn)
        .await
}

pub async fn case_when(conn: &mut PgConnection, viewer: &Viewer) -> R {
    let _ = viewer;
    sqlx::query_scalar("SELECT CASE WHEN c.visibility = 'public' THEN c.content END FROM claims c")
        .fetch_all(&mut *conn)
        .await
}

pub async fn another_column(conn: &mut PgConnection, viewer: &Viewer) -> R {
    let _ = viewer;
    sqlx::query_scalar("SELECT a.bio FROM agents a WHERE a.profile_visibility = 'public'")
        .fetch_all(&mut *conn)
        .await
}

pub async fn spliced_by_another(conn: &mut PgConnection, viewer: &Viewer, ctx: &Ctx) -> R {
    let _ = viewer;
    let sql = ctx.viewer.splice("SELECT content FROM claims c WHERE true /* {VISIBILITY:c} */", 1);
    sqlx::query_scalar(&sql).fetch_all(&mut *conn).await
}

pub async fn filtered(conn: &mut PgConnection, viewer: &Viewer, id: Uuid) -> R {
    let _ = viewer;
    sqlx::query_scalar(
        "SELECT c.content FROM claims c WHERE c.id = $1 \
         AND ($2::bool OR c.visibility = 'public' OR c.owner_group_id = ANY($3))",
    )
    .fetch_one(&mut *conn)
    .await
}

pub async fn continued(conn: &mut PgConnection, viewer: &Viewer, mf: &str) -> R {
    let _ = viewer;
    let sql = format!(
        "SELECT {mf}.content FROM claims {mf} WHERE {mf}.id = $1 AND \
         ({mf}.visibility = 'public' OR {mf}.owner_group_id = ANY($2))"
    );
    sqlx::query_scalar(&sql).fetch_one(&mut *conn).await
}

pub async fn spliced(conn: &mut PgConnection, viewer: &Viewer) -> R {
    let sql = viewer.splice("SELECT content FROM claims c WHERE true /* {VISIBILITY:c} */", 1);
    sqlx::query_scalar(&sql).fetch_all(&mut *conn).await
}
"##;
    let m = repo_unviewed(src);
    for (f, label) in [
        ("projected", "sqlx::query_as(SELECT).fetch_one"),
        ("ordered", "sqlx::query_scalar(SELECT).fetch_all"),
        ("case_when", "sqlx::query_scalar(SELECT).fetch_all"),
        ("another_column", "sqlx::query_scalar(SELECT).fetch_all"),
        ("spliced_by_another", "sqlx::query_scalar(SELECT).fetch_all"),
    ] {
        assert_eq!(
            repo_labels(&m, f),
            vec![label],
            "{f}: the marker is not a filter on this fn's viewer, so the read is unviewed"
        );
    }
    for f in ["filtered", "continued", "spliced"] {
        assert_eq!(
            repo_labels(&m, f),
            Vec::<String>::new(),
            "{f}: a filtering predicate, or a splice on the fn's own viewer, is a spend"
        );
    }
}

// ---------------------------------------------------------------------------
// The agent public-profile rule lives in ONE place (backlog 0e419970)
// ---------------------------------------------------------------------------

/// The agent public-profile rule (the profile is public, the caller IS the
/// agent, or shares a live group with it; or an admin) used to be spelled in
/// four repo statements, pinned one text by a test here. Since the
/// human-identity change it lives in one place, migration 309's
/// `epigraph_agent_disclosure`, which every identity reader calls
/// (`agent_name_disclosure_lint.rs` keeps that list). No repo statement may
/// spell it again: any live-SQL `profile_visibility = 'public'` is a copy.
/// Does this function body's LIVE SQL spell the profile rule's public arm?
fn spells_profile_rule(body: &str) -> bool {
    let probe: String = "profile_visibility = 'public'"
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let (_, live_sql) = spend_views(body);
    let sql: String = live_sql.chars().filter(|c| !c.is_whitespace()).collect();
    sql.contains(&probe)
}

#[test]
fn no_repo_statement_spells_the_agent_profile_rule() {
    let fns = repo_fns();
    // CALIBRATION (review finding tests#8b): the scan reaches the repo layer,
    // including the disclosure reader this rule moved into, so an empty
    // result is not a scanner that matched nothing.
    assert!(
        fns.len() > 200,
        "repo_fns() found only {} functions: the scan is not reaching the repo layer",
        fns.len()
    );
    assert!(
        fns.iter().any(|f| f.name == "cards_inner"),
        "CALIBRATION: repo_fns() reaches agent_lookup.rs::cards_inner"
    );
    let mut copies: Vec<String> = Vec::new();
    for f in fns {
        if spells_profile_rule(&f.body) {
            copies.push(format!("{}::{}", f.file, f.name));
        }
    }
    copies.sort();
    copies.dedup();
    assert!(
        copies.is_empty(),
        "these repo statements spell the agent profile rule instead of calling migration \
         309's `epigraph_agent_disclosure`: {copies:?}"
    );
}

/// The probe of [`no_repo_statement_spells_the_agent_profile_rule`] is not
/// vacuous (review finding tests#8b): a planted copy, in any whitespace, is
/// found through the same `spend_views` + probe path; the same text in a
/// Rust comment is not live SQL and is not.
#[test]
fn the_profile_rule_probe_finds_a_planted_copy() {
    assert!(spells_profile_rule(
        r#"{ sqlx::query("SELECT a.id FROM agents a WHERE a.profile_visibility   =  'public' OR $1") }"#
    ));
    assert!(spells_profile_rule(
        "{ sqlx::query(\"SELECT 1 FROM agents a WHERE a.profile_visibility='public'\") }"
    ));
    assert!(!spells_profile_rule(
        "{ // profile_visibility = 'public' was the old rule\n sqlx::query(\"SELECT 1\") }"
    ));
}
