//! Source ratchet for batch H-b's D1: every MCP write authors and stamps as the
//! request's principal, resolved in ONE place.
//!
//! The compiler already enforces the strongest half:
//! `claim_helper::begin_author_stamped_tx` takes a `WriteIdentity`, whose only
//! constructor is `EpiGraphMcpFull::write_identity(auth, viewer)`. What the type
//! cannot see, and these scans pin:
//!
//! 1. **No tool module resolves the server agent itself.** A tool that called
//!    `server.agent_id()` and then built its own author would bypass the
//!    resolver without touching a stamp — exactly how every tool authored as the
//!    shared signer before D1 (#505 F5). `signer_agent_id()` is the one
//!    sanctioned accessor, and it names the SIGNER (`claims.signer_id`), never an
//!    author. `tools/viewer.rs` is exempt: it is the READ principal's resolution,
//!    the `None => server.agent_id()` arm `write_identity` mirrors.
//!    Scans 1, 3 and 5 also read the service-crate files a tool's write body
//!    moved to (`MOVED_WRITE_BODIES`), so a move does not end the guard.
//! 2. **No `#[tool]` body hands a write-tool function a `None` token.** The
//!    functions take `auth: Option<&AuthContext>` and map `None` to the server
//!    agent — correct on stdio and for direct callers (the operator CLI, this
//!    suite), and precisely the pre-D1 defect if `server.rs` passed `None` over
//!    HTTP. Every body must forward the request's own `auth`.
//!
//! 3. **No tool module resolves the write identity with a `None` token.**
//! 4. **Only the resolver constructs a `WriteIdentity`** (batch H-b review):
//!    `from_resolved` is `pub(crate)`, and the review measured a tool module
//!    minting one from the signer that passed scans 1-3. Since backlog 30133ca8
//!    the type lives in `epigraph_service::write_identity`, so `from_resolved`
//!    is private to the service crate and no file here may name it; in the
//!    service crate only `Ctx`'s two resolvers (`ctx.rs`) call it.
//! 5. **The signer accessor only ever names a signer** (batch H-b review):
//!    `signer_agent_id()` returns the same agent `server.agent_id()` does, so
//!    scan 1 alone let a tool author as the shared signer through it.
//! 6. **Every write body forwards `auth`, or is listed with its reason** ("scan
//!    2b", batch H-b review): scan 2 sees only a literal `None`, so a body that
//!    forgot the token entirely was invisible.
//! 7. **Only `begin_claim_act` borrows the server agent's stamp** (batch OA1
//!    merge review): `admin_borrowed_server_identity` is `pub(crate)`, and scan 4
//!    cannot see a second caller because the constructor stays in the resolver
//!    (`epigraph_service::Ctx`, which `server.rs`'s delegate calls).
//!
//! Verified load-bearing by reverting: re-adding `let agent_id =
//! server.agent_id().await?;` to `tools/memory.rs` fails scan 1, and changing
//! `submit_claim(self, viewer, params, auth)` to `..., None)` in `server.rs`
//! fails scan 2. Scans 4, 5 and 6 each fail on their own planted mutation (see
//! each test's doc), while scans 1-3 pass on all three.

use std::path::{Path, PathBuf};

fn src() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

/// `src/tools` of this crate, as ONE literal: the shard planner reads a bare
/// `join("tools")` as the repository's top-level `tools/` directory (which
/// exists since the kanban move), and would select this ratchet for every
/// change under it.
fn tools_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src/tools")
}

/// Service-crate files that hold a tool's write body, so the scans of
/// `src/tools` (1, 3 and 5) read them too, keyed by path: `claims.rs`, where
/// `tools/claims.rs`'s submission write moved (backlog 371bd58a).
const MOVED_WRITE_BODIES: &[&str] = &["claims.rs"];

/// What scans 1, 3 and 5 read: every module directly under `src/tools`, as
/// `tools/<name>.rs`, plus the [`MOVED_WRITE_BODIES`], as
/// `epigraph-service/src/<name>.rs`; each with its comment-stripped text.
fn author_path_files() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(tools_dir()).expect("read src/tools") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let text = std::fs::read_to_string(&path).expect("read");
        out.push((format!("tools/{name}"), strip_line_comments(&text)));
    }
    let service = Path::new(env!("CARGO_MANIFEST_DIR")).join("../epigraph-service/src");
    for name in MOVED_WRITE_BODIES {
        let path = service.join(name);
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        out.push((
            format!("epigraph-service/src/{name}"),
            strip_line_comments(&text),
        ));
    }
    out.sort();
    out
}

/// Drop `//` line comments (doc comments included), so prose that quotes the
/// forbidden call does not trip the scan. String literals are kept: none of the
/// tokens below is a plausible string.
fn strip_line_comments(text: &str) -> String {
    text.lines()
        .map(|l| match l.find("//") {
            Some(i) => &l[..i],
            None => l,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Tool modules that may name `server.agent_id()` / `server_agent_id()`, and why.
const RESOLVER_EXEMPT: &[(&str, &str)] = &[(
    "tools/viewer.rs",
    "request_viewer's stdio arm: the READ principal, which write_identity mirrors",
)];

#[test]
fn no_tool_module_resolves_the_server_agent_as_an_author() {
    let mut offenders = Vec::new();
    let mut scanned = 0usize;
    for (name, text) in author_path_files() {
        if RESOLVER_EXEMPT.iter().any(|(f, _)| *f == name) {
            continue;
        }
        scanned += 1;
        for (i, line) in text.lines().enumerate() {
            // `.agent_id()` preceded by a receiver, but not `signer_agent_id()`.
            // The server's context (`epigraph_service::Ctx`, backlog 30133ca8)
            // resolves the same agent, so reaching it through the context is
            // the same bypass.
            let hit = [
                "server.agent_id()",
                "self.agent_id()",
                ".server_agent_id()",
                "Ctx::agent_id(",
                "ctx().agent_id()",
                "ctx.agent_id()",
            ]
            .iter()
            .any(|needle| line.contains(needle));
            if hit {
                offenders.push(format!("{name}:{}: {}", i + 1, line.trim()));
            }
        }
    }
    assert!(
        scanned >= 30,
        "the scan must see the tool modules; saw {scanned}"
    );
    assert!(
        offenders.is_empty(),
        "a tool module resolves the server agent directly instead of through \
         EpiGraphMcpFull::write_identity(auth, viewer) (or signer_agent_id for the signer):\n{}",
        offenders.join("\n")
    );
}

/// The `#[tool]` bodies of `server.rs`, as `(tool name, body)`.
fn tool_bodies(server_rs: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for chunk in server_rs.split("#[tool(").skip(1) {
        let Some(at) = chunk.find("async fn ") else {
            continue;
        };
        let rest = &chunk[at + "async fn ".len()..];
        let name: String = rest
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        out.push((name, rest.to_string()));
    }
    out
}

#[test]
fn every_tool_body_forwards_the_requests_own_token() {
    let text = strip_line_comments(
        &std::fs::read_to_string(src().join("server.rs")).expect("read server.rs"),
    );
    let bodies = tool_bodies(&text);
    assert!(bodies.len() > 60, "saw only {} tool bodies", bodies.len());
    let mut offenders = Vec::new();
    let mut forwarding = 0usize;
    for (name, body) in &bodies {
        // The body proper: up to the method's closing brace.
        let body = body.split("\n    }\n").next().unwrap_or(body);
        // Every `tools::` dispatch in it, except the viewer acquisition itself
        // (`tools::viewer::request_viewer(self, auth)`), which is not a write.
        for (at, _) in body.match_indices("tools::") {
            let call: String = body[at..].split(".await").next().unwrap_or("").into();
            if call.starts_with("tools::viewer::") {
                continue;
            }
            if call.contains(", None)") || call.contains(",None)") {
                offenders.push(format!("{name}: {}", call.trim()));
            }
            if call.contains(", auth)") {
                forwarding += 1;
            }
        }
    }
    assert!(
        forwarding >= 25,
        "the scan must see the write tools forwarding `auth`; saw {forwarding}"
    );
    assert!(
        offenders.is_empty(),
        "a #[tool] body passes `None` where the request's token belongs; over HTTP \
         that authors the write as the shared server signer (#505 F5):\n{}",
        offenders.join("\n")
    );
}

/// The third hole: a tool module resolving the write identity with a literal
/// `None` token. `write_identity(None, viewer)` is the stdio answer — the server
/// agent — so a tool that wrote it would author every HTTP caller's write as the
/// shared signer again while still "going through the resolver". Only the
/// request's own `auth` may be handed to it under `src/tools/`.
///
/// Verified load-bearing by reverting: changing `tools/memory.rs`'s
/// `server.write_identity(auth, viewer)` to `server.write_identity(None, viewer)`
/// fails this scan.
#[test]
fn no_tool_module_resolves_the_write_identity_without_the_requests_token() {
    let mut offenders = Vec::new();
    let mut resolver_calls = 0usize;
    for (name, text) in author_path_files() {
        let flat: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
        resolver_calls += flat.matches("write_identity(").count();
        for bad in ["write_identity(None", "write_identity( None"] {
            if flat.contains(bad) {
                offenders.push(format!("{name}: {bad}"));
            }
        }
    }
    assert!(
        resolver_calls >= 20,
        "the scan must see the tool modules' resolver calls; saw {resolver_calls}"
    );
    assert!(
        offenders.is_empty(),
        "a tool module resolves the write identity with a literal None token, which \
         authors an HTTP caller's write as the server agent:\n{}",
        offenders.join("\n")
    );
}

/// Every file under `src/` except the two that own the resolver, as
/// `(relative path, comment-stripped text)`.
fn src_files() -> Vec<(String, String)> {
    fn walk(dir: &Path, root: &Path, out: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).expect("read dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                walk(&path, root, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                let rel = path
                    .strip_prefix(root)
                    .expect("under src")
                    .to_string_lossy()
                    .to_string();
                let text = strip_line_comments(&std::fs::read_to_string(&path).expect("read"));
                out.push((rel, text));
            }
        }
    }
    let mut out = Vec::new();
    walk(&src(), &src(), &mut out);
    out
}

/// Every file under the service crate's `src/` (backlog 30133ca8 moved
/// `WriteIdentity`, its constructor and both resolvers there), as
/// `(path relative to that src, comment-stripped text)`.
fn service_src_files() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../epigraph-service/src");
    let mut out = Vec::new();
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read service src") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                let rel = path
                    .strip_prefix(&root)
                    .expect("under service src")
                    .to_string_lossy()
                    .replace('\\', "/");
                let text = strip_line_comments(&std::fs::read_to_string(&path).expect("read"));
                out.push((rel, text));
            }
        }
    }
    out.sort();
    out
}

/// Scan 4 (batch H-b review, authority-attack low-medium). `WriteIdentity`'s
/// private field is only half of the ratchet: its constructor
/// `WriteIdentity::from_resolved` is `pub(crate)`, so any module could mint an
/// identity from an agent it chose itself and pass the three scans above.
/// MEASURED by the review: `tools/memory.rs` changed to
/// `WriteIdentity::from_resolved(server.signer_agent_id().await?)` compiled and
/// passed all three. Only `write_identity.rs` (which defines it) and
/// `server.rs` (whose `write_identity` resolver is the one sanctioned caller)
/// may name it.
///
/// Verified load-bearing by reverting: planting that exact line in
/// `tools/memory.rs` fails this scan.
#[test]
fn only_the_resolver_constructs_a_write_identity() {
    let files = src_files();
    assert!(
        files.len() > 40,
        "the scan must see src/; saw {}",
        files.len()
    );
    // Since backlog 30133ca8 the type and its constructor live in the service
    // crate (`epigraph_service::write_identity`), where `from_resolved` is
    // private to that crate: no file of THIS crate may name it at all.
    let offenders: Vec<String> = files
        .iter()
        .filter(|(_, text)| text.contains("from_resolved("))
        .map(|(rel, _)| rel.clone())
        .collect();
    // In the service crate, only the two resolvers on `Ctx` (`ctx.rs`) call it,
    // and `write_identity.rs` defines it.
    let service = service_src_files();
    assert!(
        service.iter().any(|(rel, _)| rel == "ctx.rs"),
        "the scan must see the service crate's ctx.rs"
    );
    let service_offenders: Vec<String> = service
        .iter()
        .filter(|(rel, _)| rel != "ctx.rs" && rel != "write_identity.rs")
        .filter(|(_, text)| text.contains("from_resolved("))
        .map(|(rel, _)| format!("epigraph-service/src/{rel}"))
        .collect();
    let defined = service
        .iter()
        .find(|(rel, _)| rel == "write_identity.rs")
        .map_or(0, |(_, t)| t.matches("from_resolved(").count());
    assert_eq!(
        defined, 1,
        "epigraph-service's write_identity.rs defines from_resolved and calls it nowhere"
    );
    let in_ctx = service
        .iter()
        .find(|(rel, _)| rel == "ctx.rs")
        .map_or(0, |(_, t)| t.matches("from_resolved(").count());
    // EXACTLY three (batch OA1 merge review): `write_identity`'s stdio arm and
    // its HTTP arm, and `admin_borrowed_server_identity`. A fourth constructor
    // would be a new way to mint an identity that none of the scans here pins;
    // add it only with a scan of its own.
    assert_eq!(
        in_ctx, 3,
        "epigraph-service's ctx.rs constructs a WriteIdentity in a place this ratchet does \
         not know"
    );
    assert!(
        service_offenders.is_empty(),
        "a service-crate module constructs a WriteIdentity outside the resolvers:\n{}",
        service_offenders.join("\n")
    );
    assert!(
        offenders.is_empty(),
        "a module constructs a WriteIdentity itself instead of through \
         EpiGraphMcpFull::write_identity(auth, viewer):\n{}",
        offenders.join("\n")
    );
}

/// Scan 7 (batch OA1 merge review). `EpiGraphMcpFull::admin_borrowed_server_identity`
/// hands a `claims:admin` caller the server agent's write stamp. It is
/// `pub(crate)`, so any module could call it and borrow that stamp for a tool
/// OA1 never licensed, and scan 4 would not notice (the constructor stays in
/// server.rs). The ONE sanctioned caller is `tools/supersede.rs`
/// (`begin_claim_act`, for `supersede_claim` and `mark_duplicate` on a claim
/// the admin does not write), exactly once; server.rs only defines it.
///
/// Verified load-bearing by planting: a reference to the borrow added to
/// `tools/claims.rs` fails this scan (the file appears in the call list).
#[test]
fn only_begin_claim_act_borrows_the_server_stamp() {
    const NEEDLE: &str = "admin_borrowed_server_identity(";
    let files = src_files();
    let mut calls: Vec<(String, usize)> = files
        .iter()
        .map(|(rel, text)| (rel.clone(), text.matches(NEEDLE).count()))
        .filter(|(_, n)| *n > 0)
        .collect();
    calls.sort();
    // server.rs: the delegate's definition and its one call into
    // `epigraph_service::Ctx::admin_borrowed_server_identity` (backlog 30133ca8).
    assert_eq!(
        calls,
        vec![
            ("server.rs".to_string(), 2),
            ("tools/supersede.rs".to_string(), 1)
        ],
        "admin_borrowed_server_identity may be defined in server.rs (as a delegate of the \
         service crate's Ctx) and called only from tools/supersede.rs::begin_claim_act; a new \
         borrower of the server agent's stamp needs its own review"
    );
    let service_calls: Vec<(String, usize)> = service_src_files()
        .iter()
        .map(|(rel, text)| (rel.clone(), text.matches(NEEDLE).count()))
        .filter(|(_, n)| *n > 0)
        .collect();
    assert_eq!(
        service_calls,
        vec![("ctx.rs".to_string(), 1)],
        "the service crate only defines admin_borrowed_server_identity (on Ctx); nothing there \
         may call it"
    );
    let supersede = &files
        .iter()
        .find(|(rel, _)| rel == "tools/supersede.rs")
        .expect("tools/supersede.rs")
        .1;
    let body_at = supersede
        .find("async fn begin_claim_act")
        .expect("calibration: begin_claim_act must be found");
    // The body ends at the first closing brace in column 0 (rustfmt layout).
    let body_end = supersede[body_at..]
        .find("\n}\n")
        .map(|i| body_at + i)
        .expect("calibration: begin_claim_act's closing brace must be found");
    assert!(
        supersede[body_at..body_end].contains(NEEDLE),
        "the one call in tools/supersede.rs must be inside begin_claim_act"
    );
}

/// Scan 8 (ownership P5, migration 439). `SecurityEventRepository::record_admin_borrow`
/// records a `claims:admin` borrow on the borrowed transaction, and the claims
/// trigger then credits the recorded caller across humans. Its sanctioned calls
/// in the whole workspace are two, both in `tools/supersede.rs`:
/// `begin_claim_act`, on the transaction it stamped as the server agent and
/// before it hands that transaction to any act, and `mark_duplicates_onto`, for the further sources of a batch
/// on the transaction `begin_claim_act` opened, only for a source whose own
/// gate borrowed, and before any mark. The repository only defines it (and
/// names the SQL definer `epigraph_record_admin_borrow`). Another caller would
/// be a new borrow path that needs its own review.
///
/// The one other writer of a `claims.admin_borrow` row is pinned here too:
/// `SecurityEventRepository::audit_admin_borrowed_unmark`, called once, by
/// `BorrowedUnmarkAudit::check` on the un-mark's maintenance transaction.
///
/// Verified load-bearing by planting: a second `record_admin_borrow(` call
/// added to `tools/claims.rs` fails this scan (the file appears in the call
/// list).
#[test]
fn only_the_claim_acts_record_an_admin_borrow() {
    const NEEDLE: &str = "record_admin_borrow(";
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut roots = Vec::new();
    for group in ["crates", "tests"] {
        let Ok(entries) = std::fs::read_dir(workspace.join(group)) else {
            continue;
        };
        for entry in entries {
            let dir = entry.expect("entry").path();
            if dir.join("src").is_dir() {
                roots.push(dir.join("src"));
            }
        }
    }
    assert!(
        roots.len() >= 15,
        "the scan must see the workspace's crates; saw {}",
        roots.len()
    );
    let mut calls: Vec<(String, usize)> = Vec::new();
    let mut audits: Vec<(String, usize)> = Vec::new();
    let mut definitions = 0usize;
    while let Some(dir) = roots.pop() {
        for entry in std::fs::read_dir(&dir).expect("read dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                roots.push(path);
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let text = strip_line_comments(&std::fs::read_to_string(&path).expect("read"));
            let audited = text.matches("audit_admin_borrowed_unmark(").count();
            if audited > 0 {
                audits.push((
                    path.strip_prefix(&workspace)
                        .expect("under the workspace")
                        .to_string_lossy()
                        .replace('\\', "/"),
                    audited,
                ));
            }
            let mut n = 0usize;
            for line in text.lines().filter(|l| l.contains(NEEDLE)) {
                if line.contains("fn record_admin_borrow(") {
                    definitions += 1;
                } else if !line.contains("epigraph_record_admin_borrow(") {
                    n += line.matches(NEEDLE).count();
                }
            }
            if n > 0 {
                let rel = path
                    .strip_prefix(&workspace)
                    .expect("under the workspace")
                    .to_string_lossy()
                    .replace('\\', "/");
                calls.push((rel, n));
            }
        }
    }
    calls.sort();
    assert_eq!(
        definitions, 1,
        "CALIBRATION: the repository's definition of record_admin_borrow must be seen once"
    );
    assert_eq!(
        calls,
        vec![("crates/epigraph-mcp/src/tools/supersede.rs".to_string(), 2)],
        "record_admin_borrow may be called only from tools/supersede.rs::begin_claim_act and \
         ::mark_duplicates_onto; a new recorder of a claims:admin borrow needs its own review"
    );
    audits.sort();
    assert_eq!(
        audits,
        vec![
            (
                "crates/epigraph-db/src/repos/security_event.rs".to_string(),
                1
            ),
            ("crates/epigraph-mcp/src/tools/supersede.rs".to_string(), 1),
        ],
        "audit_admin_borrowed_unmark is defined once and called only from tools/supersede.rs; a \
         new direct writer of a claims.admin_borrow row needs its own review"
    );
    let supersede = std::fs::read_to_string(tools_dir().join("supersede.rs")).expect("read");
    let body_at = supersede
        .find("async fn begin_claim_act")
        .expect("calibration: begin_claim_act must be found");
    let body_end = supersede[body_at..]
        .find("\n}\n")
        .map(|i| body_at + i)
        .expect("calibration: begin_claim_act's closing brace must be found");
    let body = &supersede[body_at..body_end];
    let borrowed = body
        .find(
            "let mut tx = crate::claim_helper::begin_author_stamped_tx(server, server_agent, tool)",
        )
        .expect("begin_claim_act opens the borrowed transaction as the server agent");
    let record = body
        .find(NEEDLE)
        .expect("the one call must be inside begin_claim_act");
    // Since 440 the record is the only thing that names the caller, so every
    // way out of the function with the borrowed transaction is after it.
    let handed_out = borrowed
        + body[borrowed..]
            .find("Ok((")
            .expect("calibration: begin_claim_act returns the borrowed transaction");
    assert!(
        borrowed < record
            && record < handed_out
            && body[record..].starts_with("record_admin_borrow(\n        &mut tx,"),
        "begin_claim_act records the borrow on the borrowed transaction, before returning it"
    );

    let body_of = |start: &str| {
        let at = supersede
            .find(start)
            .unwrap_or_else(|| panic!("calibration: `{start}` must be found"));
        let end = supersede[at..].find("\n}\n").expect("closing brace");
        &supersede[at..at + end]
    };
    let batch = body_of("async fn mark_duplicates_onto");
    let opened = batch
        .find("let (mut tx, actor, caller, first_borrow) = begin_claim_act(")
        .expect("the batch's transaction is begin_claim_act's");
    let per_borrow = batch
        .find("in borrows\n")
        .expect("the further records are taken from the gates' borrows");
    let record = batch
        .find(NEEDLE)
        .expect("the second call must be inside mark_duplicates_onto");
    let act = batch
        .find("mark_duplicate_act_attributed_conn(")
        .expect("the batch's act");
    assert!(
        opened < per_borrow
            && per_borrow < record
            && record < act
            && batch[record..].starts_with("record_admin_borrow(\n            &mut tx,"),
        "mark_duplicates_onto records each borrowed source on the batch's own transaction, \
         before any mark"
    );
    assert!(
        body_of("impl admin_cascade::UnmarkPrecondition for BorrowedUnmarkAudit")
            .contains("audit_admin_borrowed_unmark(\n            tx,"),
        "the un-mark's audit row is written on the un-mark's own transaction"
    );
}

/// Receivers whose `.agent_id()` is not a context's, each with its type. A
/// row is a reviewed exemption from
/// [`no_other_crate_borrows_the_stamp_or_resolves_the_server_agent`]; never
/// add one for a server or a context.
const NON_SERVER_AGENT_ID_RECEIVERS: &[(&str, &str)] = &[
    (
        "event",
        "epigraph-api's security audit event (`SecurityEvent::agent_id`), the event's actor",
    ),
    (
        "events[0]",
        "the same audit event type, read from a list in that module's tests",
    ),
];

/// Whether `line` (comments already stripped) carries one of `needles`. A
/// `.agent_id()` counts unless the receiver right before it (an identifier,
/// with any `[index]`) is a listed non-server receiver, so
/// `(*server).agent_id()` and `ServiceHost::ctx(&server).agent_id()` count as
/// well.
fn offending_line(line: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| {
        if *n != ".agent_id()" {
            return line.contains(n);
        }
        line.match_indices(n).any(|(at, _)| {
            let receiver: String = line[..at]
                .chars()
                .rev()
                .take_while(|c| c.is_alphanumeric() || matches!(c, '_' | '[' | ']'))
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            !NON_SERVER_AGENT_ID_RECEIVERS
                .iter()
                .any(|(r, _)| *r == receiver)
        })
    })
}

/// The line matcher behind the workspace scan catches every spelling that
/// reaches `Ctx::agent_id` through the server's `Deref`, and passes the
/// listed non-server receiver.
#[test]
fn the_workspace_scan_matches_every_spelling_of_the_server_agent() {
    let needles = &[".agent_id()", ".write_identity("];
    for line in [
        "let me = server.agent_id().await?;",
        "let me = (*server).agent_id().await?;",
        "let me = ServiceHost::ctx(&server).agent_id().await?;",
        "let me = self.ctx.agent_id().await?;",
        "let id = server.write_identity(None, &viewer).await?;",
        "if event.agent_id() == server.agent_id().await? {",
    ] {
        assert!(offending_line(line, needles), "missed: {line}");
    }
    assert!(!offending_line(
        "if event.agent_id() != Some(agent_id) {",
        needles
    ));
    assert!(!offending_line(
        "assert_eq!(events[0].agent_id(), Some(agent1));",
        needles
    ));
    assert!(offending_line(
        "let me = servers[0].agent_id().await?;",
        needles
    ));
}

/// Identifiers and single punctuation characters of `text`, with their lines;
/// `::` is one token. Enough of Rust's lexing to read paths and `use` trees,
/// whatever their line breaks.
fn path_tokens(text: &str) -> Vec<(usize, String)> {
    let mut tokens: Vec<(usize, String)> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let mut rest = line;
        while let Some(c) = rest.chars().next() {
            let len = if c.is_alphanumeric() || c == '_' {
                rest.find(|c: char| !(c.is_alphanumeric() || c == '_'))
                    .unwrap_or(rest.len())
            } else if rest.starts_with("::") {
                2
            } else {
                c.len_utf8()
            };
            if !c.is_whitespace() {
                tokens.push((i + 1, rest[..len].to_string()));
            }
            rest = &rest[len..];
        }
    }
    tokens
}

/// Every path that starts at `tokens[at]`, a `use` tree's groups expanded, as
/// its segments; a renamed leaf ends in `as`. Returns the index after it.
fn expand_paths(
    tokens: &[(usize, String)],
    mut at: usize,
    prefix: &[String],
    out: &mut Vec<Vec<String>>,
) -> usize {
    let token = |i: usize| tokens.get(i).map_or("", |(_, t)| t.as_str());
    let mut path = prefix.to_vec();
    loop {
        if token(at) == "{" {
            at += 1;
            while !matches!(token(at), "}" | "") {
                if token(at) == "," {
                    at += 1;
                } else {
                    at = expand_paths(tokens, at, &path, out);
                }
            }
            return at + 1;
        }
        path.push(token(at).to_string());
        at += 1;
        if token(at) != "::" {
            break;
        }
        at += 1;
    }
    if token(at) == "as" {
        path.push("as".to_string());
        at += 2;
    }
    out.push(path);
    at
}

/// The line and spelling of each place in `text` that can name the service
/// crate's `Ctx` from another crate: the type itself, by path or import,
/// renamed or not; anything in its module `ctx`; and what would let a later
/// line name it unseen, that is a glob of the crate's root and a second name
/// for the crate. `epigraph_mcp` is read the same way, since it could
/// re-export the type.
fn service_ctx_paths(text: &str) -> Vec<(usize, String)> {
    let tokens = path_tokens(text);
    let mut found = Vec::new();
    for (i, (line, token)) in tokens.iter().enumerate() {
        if token != "epigraph_service" && token != "epigraph_mcp" {
            continue;
        }
        let mut paths = Vec::new();
        expand_paths(&tokens, i, &[], &mut paths);
        for path in paths {
            let names: Vec<&str> = path[1..].iter().map(String::as_str).collect();
            let reaches = names.contains(&"Ctx")
                || matches!(names[..], ["ctx", ..] | ["*"] | ["as"] | ["self", "as"]);
            if reaches {
                found.push((*line, path.join("::")));
            }
        }
    }
    found
}

/// The path matcher behind the workspace scan sees every way to name the
/// context, on one line or several, and passes what the API crate rightly uses.
#[test]
fn the_workspace_scan_matches_every_way_to_name_the_service_context() {
    for text in [
        "use epigraph_service::Ctx;",
        "use epigraph_service::Ctx as Aliased;",
        "use epigraph_service::ctx::Ctx as Aliased;",
        "use epigraph_service::{errors::ServiceError, Ctx as Aliased};",
        "use epigraph_service::{\n    claims::{self, EmbeddingSource},\n    ctx::{\n        Ctx,\n    },\n};",
        "use {uuid::Uuid, epigraph_service::Ctx as Aliased};",
        "pub use epigraph_service::Ctx;",
        "type Aliased = epigraph_service::Ctx;",
        "let c = epigraph_service :: Ctx::new(pool);",
        "let c = <::epigraph_service::Ctx>::new(pool);",
        "use epigraph_service::ctx;",
        "use epigraph_service::ctx as c;",
        "use epigraph_service::*;",
        "use epigraph_service as svc;",
        "extern crate epigraph_service as svc;",
        "use epigraph_service::{self as svc};",
        "use epigraph_mcp::server::Ctx;",
    ] {
        assert_eq!(service_ctx_paths(text).len(), 1, "{text}");
    }
    for text in [
        "use epigraph_service::{ServiceError, ServiceHost};",
        "use epigraph_service::rulings_docket::read as core;",
        "use epigraph_service::recall_context as core;",
        "use epigraph_service::ingest::{\n    prepare_ingest, IngestHost,\n};",
        "let s = epigraph_service::catalog::required_scope(tool);",
        "struct Ctx { map: Uuid } let c = Ctx { map };",
        "use epigraph_mcp::embed as e;",
    ] {
        assert_eq!(service_ctx_paths(text), vec![], "{text}");
    }
}

/// Scans 1 and 7 across the WORKSPACE (backlog 30133ca8). Moving the
/// resolvers to `epigraph_service::Ctx` made them `pub` there, and
/// `EpiGraphMcpFull` derefs to its `Ctx`, so a crate that is neither this one
/// nor the service crate could now borrow the server agent's stamp
/// (`admin_borrowed_server_identity`) or resolve the server agent itself
/// (`Ctx::agent_id`), where before both were `pub(crate)` here. Scans 1 and 7
/// read only this crate's and the service crate's sources, so this one reads
/// every other `crates/*/src` and `tests/*/src` and allows none: a front end
/// that needs either is a new borrower or a new author resolution, and needs
/// its own review and its own row in scans 1 / 7.
///
/// Rust skips a private inherent method and keeps looking through `Deref`, so
/// `server.agent_id()` on an `EpiGraphMcpFull` resolves to `Ctx::agent_id`
/// from any crate, although the server's own `agent_id` is `pub(crate)`. The
/// scan therefore matches the method call `.agent_id()` on ANY receiver, not
/// just the spellings that name the context, and exempts only the receivers in
/// [`NON_SERVER_AGENT_ID_RECEIVERS`], each a type that is not a context. It
/// also refuses, outside the two crates: minting a write identity
/// (`.write_identity(`), building a context (`Ctx::new(` and
/// `Ctx::for_attesting_signer(`), whose own agent is the one
/// `write_identity(None, ..)` answers, and calling the
/// service crate's author-authority helpers directly, including the
/// author-stamped embed in `epigraph_service::claims` (backlog 371bd58a),
/// which stamps a store as whatever author UUID its caller names.
///
/// A needle such as `Ctx::new(` sees only the type's own name, so the scan also
/// refuses any path to, import of or other name for the service `Ctx`
/// ([`service_ctx_paths`]): under an alias, `Aliased::new(` would build a
/// context that may author as its own agent. A dependency renamed in a
/// `Cargo.toml` is not seen.
///
/// `read_as` is not matched: it stamps a connection with a viewer the caller
/// already holds, which `epigraph_db::ScopedPool::read_as` (public) does too,
/// and the API's own `AppState::read_as` would make the needle all noise.
///
/// One reviewed exception, `epigraph-api`'s `mcp_write_host.rs`: the HTTP
/// twins of the MCP write tools run the service crate's cores, which need a
/// context. It is built in that file only, exactly once, through
/// `Ctx::for_attesting_signer`, whose agent is the API's SIGNER; the author is
/// always the request's token's, and that context refuses to author with no
/// token (backlog fff61b9e). That file imports the type once, privately and
/// under its own name. Every other needle still applies to it.
///
/// The second, `epigraph-cli`'s `bin/ingest_document.rs` (backlog ac09c8d7):
/// an operator bin that signs with the key it is given and authors as that
/// key's agent, on the maintenance pool. It did so through an
/// `EpiGraphMcpFull` before, which the scan does not see; now it builds the
/// context itself, in one `Ctx::new(` that declares the privileged pool in the
/// same expression, and imports the type once, privately and under its own
/// name. Every other needle still applies to it.
///
/// Verified load-bearing by planting: a call to
/// `admin_borrowed_server_identity(` in an `epigraph-cli` source file fails
/// it, and so does `server.agent_id()` there; a second
/// `Ctx::for_attesting_signer(` in the API write host fails it too, and so do
/// `use epigraph_service::Ctx as Aliased;` in an API route file and `pub use`
/// of the type in the write host.
#[test]
fn no_other_crate_borrows_the_stamp_or_resolves_the_server_agent() {
    const API_WRITE_HOST: &str = "epigraph-api/src/mcp_write_host.rs";
    const FOR_ATTESTING_SIGNER: &str = "Ctx::for_attesting_signer(";
    const PRIVATE_IMPORT: &str = "\nuse epigraph_service::{Ctx, ServiceError, ServiceHost};\n";
    const CLI_INGEST: &str = "epigraph-cli/src/bin/ingest_document.rs";
    const CTX_NEW: &str = "Ctx::new(";
    const CLI_INGEST_CONTEXT: &str =
        "let ctx = Ctx::new(pool, Arc::new(signer), None).on_a_privileged_pool(";
    const NEEDLES: &[&str] = &[
        "admin_borrowed_server_identity(",
        ".agent_id()",
        ".server_agent_id()",
        ".write_identity(",
        CTX_NEW,
        FOR_ATTESTING_SIGNER,
        "author_write_authority",
        "begin_author_stamped_tx",
        "store_embedding_author_stamped",
        "embed_claim_author_stamped",
    ];
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut roots = Vec::new();
    for group in ["crates", "tests"] {
        let Ok(entries) = std::fs::read_dir(workspace.join(group)) else {
            continue;
        };
        for entry in entries {
            let dir = entry.expect("entry").path();
            let name = dir.file_name().unwrap().to_string_lossy().to_string();
            if name == "epigraph-mcp" || name == "epigraph-service" {
                continue;
            }
            if dir.join("src").is_dir() {
                roots.push(dir.join("src"));
            }
        }
    }
    assert!(
        roots.len() >= 15,
        "the scan must see the workspace's crates; saw {}",
        roots.len()
    );
    let mut offenders = Vec::new();
    let mut scanned = 0usize;
    let mut api_contexts = 0usize;
    let mut cli_contexts = 0usize;
    while let Some(dir) = roots.pop() {
        for entry in std::fs::read_dir(&dir).expect("read dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                roots.push(path);
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            scanned += 1;
            let api_write_host = path.ends_with(API_WRITE_HOST);
            let cli_ingest = path.ends_with(CLI_INGEST);
            let text = strip_line_comments(&std::fs::read_to_string(&path).expect("read"));
            let mut contexts = service_ctx_paths(&text);
            if api_write_host || cli_ingest {
                let file = path.display();
                assert!(
                    text.contains(PRIVATE_IMPORT),
                    "{file} imports the service Ctx privately, under its own name"
                );
                assert_eq!(contexts.len(), 1, "{file}: {contexts:?}");
                contexts.clear();
            }
            for (line, spelling) in contexts {
                offenders.push(format!("{}:{line}: {spelling}", path.display()));
            }
            for (i, line) in text.lines().enumerate() {
                let reviewed = api_write_host && line.contains(FOR_ATTESTING_SIGNER);
                api_contexts += usize::from(reviewed);
                let reviewed_cli = cli_ingest && line.contains(CLI_INGEST_CONTEXT);
                cli_contexts += usize::from(reviewed_cli);
                let needles: Vec<&str> = NEEDLES
                    .iter()
                    .copied()
                    .filter(|n| !(reviewed && *n == FOR_ATTESTING_SIGNER))
                    .filter(|n| !(reviewed_cli && *n == CTX_NEW))
                    .collect();
                if offending_line(line, &needles) {
                    offenders.push(format!("{}:{}: {}", path.display(), i + 1, line.trim()));
                }
            }
        }
    }
    assert!(scanned > 300, "the scan saw only {scanned} files");
    assert_eq!(
        api_contexts, 1,
        "{API_WRITE_HOST} builds the API's one write context, once"
    );
    assert_eq!(
        cli_contexts, 1,
        "{CLI_INGEST} builds the ingest CLI's one context, once, on a declared privileged pool"
    );
    assert!(
        offenders.is_empty(),
        "a crate other than epigraph-mcp / epigraph-service borrows the server agent's stamp or \
         resolves the server agent through its Ctx, or can name that Ctx at all; that needs its \
         own review (scans 1 and 7):\n{}",
        offenders.join("\n")
    );
}

/// `#[tool]` bodies that run a WRITE (their `SCOPE_MAP` scope is not a `:read`
/// scope, `epigraph_mcp::scope_map::tool_writes`, the rule the read-only and
/// elevated-write dispatch gates read; backlog 9ab1ffcb) and do
/// NOT forward the request's `auth`, each with the reason. A new write tool
/// that forgets `auth` is invisible to scan 2, which only sees a literal
/// `None`; this list makes forgetting it a test failure instead (batch H-b
/// review). Remove a row when its tool starts forwarding `auth`; never add one
/// without the reason.
const WRITE_BODIES_WITHOUT_AUTH: &[(&str, &str)] = &[
    (
        "backfill_embeddings",
        "maintenance session over the maintenance connection, gated by claims:admin before the \
         body runs; writes no authored row",
    ),
    (
        "countersign_authorship",
        "acts as the caller's stamped VIEWER, not a write identity: it begins a transaction \
         stamped with that viewer (`begin_as`), whose `epigraph.principal_id` is the caller \
         migration 208's definer authorizes against (the named agent itself, or its live \
         operator). It authors no row: it adds a decision label to an existing authorship and \
         writes one audit row",
    ),
    (
        "create_frame",
        "frames are an instance-wide registry with no author column; R3 checklist",
    ),
    (
        "recompute_beliefs",
        "maintenance session over the maintenance connection; writes derived caches only",
    ),
    (
        "refresh_workflow_promotion",
        "acts as the caller's stamped VIEWER, not a write identity: the promotion verdict is a \
         property of an existing claim (no author column), written on one transaction stamped \
         with that viewer (`begin_as`) and gated on its owner group",
    ),
    (
        "start_workflow_run",
        "acts as the caller's stamped VIEWER, not a write identity: one transaction stamped \
         with that viewer (`begin_as`) inserts the run row, and migration 425's \
         `workflow_runs_insert` policy admits it only when its principal_id is that \
         transaction's `epigraph.principal_id`. The row has no author column and the tool \
         authors no claim",
    ),
    (
        "sweep_semantic_duplicates",
        "maintenance session over the maintenance connection, gated by claims:admin",
    ),
];

/// Scan 2b (batch H-b review): every write body forwards `auth`, or is listed
/// above with its reason. The list is also checked for STALE rows, so it
/// cannot silently outlive a conversion.
///
/// Verified load-bearing by reverting: renaming `auth` to `a` in
/// `publish_event`'s body (so it forwards the token under another name the
/// scan cannot see) fails this scan, and so does deleting any row above.
#[test]
fn every_write_body_forwards_auth_or_is_listed() {
    let text = strip_line_comments(
        &std::fs::read_to_string(src().join("server.rs")).expect("read server.rs"),
    );
    let mut unlisted = Vec::new();
    let mut stale = Vec::new();
    let mut writes = 0usize;
    for (name, body) in tool_bodies(&text) {
        let body = body.split("\n    }\n").next().unwrap_or(&body).to_string();
        if !epigraph_mcp::scope_map::tool_writes(&name) {
            continue;
        }
        writes += 1;
        // A dispatch into a tool module that hands over the token; the viewer
        // acquisition (`tools::viewer::request_viewer(self, auth)`) is not one.
        let forwards = body.match_indices("tools::").any(|(at, _)| {
            let call = body[at..].split(".await").next().unwrap_or("");
            !call.starts_with("tools::viewer::")
                && (call.contains(", auth)") || call.contains(",auth)"))
        });
        let listed = WRITE_BODIES_WITHOUT_AUTH.iter().any(|(n, _)| *n == name);
        match (forwards, listed) {
            (false, false) => unlisted.push(name),
            (true, true) => stale.push(name),
            _ => {}
        }
    }
    for (name, _) in WRITE_BODIES_WITHOUT_AUTH {
        if !text.contains(&format!("async fn {name}(")) {
            stale.push(format!("{name} (no such tool)"));
        }
    }
    assert!(
        writes >= 35,
        "the scan must see the write tools; saw {writes}"
    );
    assert!(
        unlisted.is_empty(),
        "a write #[tool] body does not forward the request's auth, so the tool cannot author \
         or authorize as the caller over HTTP; forward it, or list the tool with its reason:\n{}",
        unlisted.join("\n")
    );
    assert!(
        stale.is_empty(),
        "WRITE_BODIES_WITHOUT_AUTH lists tools that now forward auth (or no longer exist); \
         delete the rows:\n{}",
        stale.join("\n")
    );
}

/// Scan 5 (batch H-b review, compat-and-R3 low): scan 1 forbids
/// `server.agent_id()` in tool modules but not `signer_agent_id()`, which
/// returns the same agent. Its value must only ever be a SIGNER: every call is
/// bound to a `signer*`-named variable, and no such variable is handed to an
/// author position.
///
/// Verified load-bearing by reverting: planting
/// `let _author = server.signer_agent_id().await?;` in `tools/memory.rs` fails
/// the binding half; `agent_id: signer_agent_id` in a struct literal fails the
/// position half.
#[test]
fn the_signer_accessor_only_ever_names_a_signer() {
    let mut offenders = Vec::new();
    let mut calls = 0usize;
    for (name, text) in author_path_files() {
        for (i, line) in text.lines().enumerate() {
            let t = line.trim();
            if t.contains("signer_agent_id()") {
                calls += 1;
                if !t.starts_with("let signer") {
                    offenders.push(format!("{name}:{}: {t}", i + 1));
                }
            }
        }
        let flat: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
        for bad in [
            "agent_id: signer",
            "author: signer",
            "let agent_id = signer",
            "let author = signer",
            "begin_author_stamped_tx(server, signer",
        ] {
            if flat.contains(bad) {
                offenders.push(format!("{name}: `{bad}`"));
            }
        }
    }
    assert!(
        calls >= 4,
        "the scan must see the signer accessor's call sites; saw {calls}"
    );
    assert!(
        offenders.is_empty(),
        "the server's SIGNER (signer_agent_id) is bound to something other than a signer, or \
         handed to an author position; authors come from write_identity:\n{}",
        offenders.join("\n")
    );
}
