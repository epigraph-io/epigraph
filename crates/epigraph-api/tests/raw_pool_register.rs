//! Source ratchet: every function of `epigraph-api` that can reach the RAW
//! (unstamped) pool is registered here by `(file, function)`, with an exact
//! count, a class and a reason. A function that names the pool without an
//! entry, or with another count, fails, and a routed mutating handler may not
//! itself hold a [`ReadOnly`] entry. The class and the reason are what the
//! author and the reviewer state; the scan checks where the pool is named and
//! how often.
//!
//! # Why
//!
//! On the application role FORCEd row security admits a write only for the
//! groups STAMPED on its connection. A handler that writes on
//! `state.db_pool` carries no stamp, so its write is refused (or matches zero
//! rows, with no error) for everybody, whatever the caller may write. The
//! target is `AppState::write_as`, one transaction stamped with the caller's
//! viewer (backlog 97ae5b9c).
//!
//! `epigraph-db/tests/no_unscoped_pool.rs` counts the same field per FILE and
//! exempts whole files, so a new write in a file that already holds a read
//! can trade places with a converted one, and it names no function. This
//! register is per function and says why each one is there. The MCP server's
//! twin is `epigraph-mcp/tests/raw_pool_register.rs`.
//!
//! # What counts as a site
//!
//! Over the production source under `src/` (comments, literals and every
//! `#[cfg(test)]` item blanked, out-of-line test modules skipped), except
//! `src/bin/` (see below):
//!
//! 1. the identifier `db_pool`: a field access, a destructured field, a
//!    parameter or a local of that name;
//! 2. `.inner()` or `ScopedPool::inner`, which hands out a `ScopedPool`'s raw
//!    pool;
//! 3. each use of a local bound from a site: `let pool = &state.db_pool;`,
//!    `let mut conn = pool.acquire()..`, `let repo = Repo::new(pool.clone())`,
//!    followed through further `let`s.
//!
//! A site belongs to the innermost function around it. A helper is therefore
//! caught where IT names the pool, whichever file it lives in and whoever
//! calls it; a helper that takes the pool as an argument is caught at the
//! caller that names the pool to pass it.
//!
//! # What a site is spent on, and the other pools
//!
//! `raw_pool_register/uses.rs` records the USE of each of these sites, so a
//! read traded for a write fails at an unchanged count, and registers in the
//! same exact form every pool that is not `AppState`'s: a `PgPool` parameter
//! or struct field, a call that returns a pool or a connection taken from one,
//! one opened on the spot, and `src/bin/`.
//!
//! # What it does not see
//!
//! What a function of ANOTHER crate does with the pool it is passed (a repo
//! built over a clone, the MCP service context `McpWriteHost` builds, whose
//! register is that crate's), or where a connection another crate's function
//! returns came from.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[path = "raw_pool_register/uses.rs"]
mod uses;

/// Why a function may hold the raw pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    /// Reads only, for a GET route or a gauge. Never allowed in a mutating
    /// route handler: [`a_mutating_handler_holds_no_read_only_entry`].
    ReadOnly,
    /// A mutating handler's READS that must run before a stamp for the write
    /// can be resolved. Its writes are stamped.
    ReadsBeforeTheStamp,
    /// Runs before any viewer exists: token, login, registration and passkey
    /// ceremonies, and the resolution of the viewer itself.
    PreViewer,
    /// Writes only tables that carry no row security, so a stamp decides
    /// nothing.
    NoRowSecurity,
    /// Builds, probes or hands over the pool at process start or in tests.
    Wiring,
    /// Writes a table with row security, unstamped. Must be converted.
    ToConvert,
}
use Class::{NoRowSecurity, PreViewer, ReadOnly, ReadsBeforeTheStamp, ToConvert, Wiring};

const OAUTH: &str = "an OAuth endpoint: the request carries a client credential, a code or a \
     token to be exchanged, and no viewer exists until it answers. The OAuth tables carry no \
     row security, `agents` is readable by every session, and `security_events` accepts an \
     insert from a session without a principal";
const CEREMONY: &str =
    "a passkey ceremony step: the browser holds a ticket, not a token, so there \
     is no viewer to stamp. Every statement is a SECURITY DEFINER function that takes the \
     ticket and applies its own checks";
const POSTURE: &str = "a boot or gauge probe of the application pool ITSELF (its role, its \
     triggers, what it can see unstamped): a stamped connection would answer another question";

/// `(file under src/, function, sites, class, reason)`, exact both ways.
///
/// Lower a count when a site goes; delete a row at zero. A new row needs a
/// class its handler may hold and a reason that is true of what it writes.
#[rustfmt::skip]
const REGISTER: &[(&str, &str, usize, Class, &str)] = &[
    ("boot/start.rs", "boot", 7, Wiring,
        "boot: the server's start-up (#1575 moved it out of bin/server.rs): builds the state, runs the posture gates and starts the background watches; it serves no request on the pool itself"),
    ("boot/start.rs", "spawn_tenancy_sampler", 3, ReadOnly,
        "the undeclared-write gauge and its canary, sampled on a timer: an operational counter with no content and no tenancy columns, read by no request"),
    ("jobs_drain.rs", "build_job_runner", 2, Wiring,
        "hands the job runner its handler pool; job handlers act as system agents and take their own stamps"),
    ("lib.rs", "build_app_for_tests_with_admin_cascade", 2, Wiring,
        "builds the test application's maintenance pool; no production caller"),
    ("mcp_write_host.rs", "from_state", 1, Wiring,
        "builds the shared write service's context, which holds a pool beside the scoped pool; its unstamped uses are registered in `epigraph-mcp/tests/raw_pool_register.rs`"),
    ("middleware/bearer.rs", "access_token_is_revoked", 1, PreViewer,
        "asks whether the presented token is revoked, before the request has a viewer; the table has no row security"),
    ("middleware/bearer.rs", "admit_delegated", 1, PreViewer,
        "asks a SECURITY DEFINER function whether a delegated token's binding is live, before the request has a viewer"),
    ("middleware/bearer.rs", "extract_viewer", 2, PreViewer,
        "resolves the request's viewer: this is where the stamp comes from"),
    ("middleware/rate_limit.rs", "refuse_if_limited", 2, PreViewer,
        "records the refusal of a request that never reaches a handler, in a detached task; `security_events` accepts the unstamped insert"),
    ("oauth/authorize.rs", "authorize_endpoint", 2, PreViewer, OAUTH),
    ("oauth/authorize.rs", "callback_endpoint", 2, PreViewer, OAUTH),
    ("oauth/authorize.rs", "consent_endpoint", 2, PreViewer, OAUTH),
    ("oauth/device.rs", "exchange_endpoint", 1, PreViewer, OAUTH),
    ("oauth/providers/provision.rs", "provision_external_user", 1, PreViewer, OAUTH),
    ("oauth/providers/provision.rs", "provision_external_user_client", 6, PreViewer, OAUTH),
    ("oauth/register.rs", "register_endpoint", 3, PreViewer, OAUTH),
    ("oauth/revoke.rs", "revoke_endpoint", 2, PreViewer, OAUTH),
    ("oauth/run_token.rs", "handle_run_token_grant", 4, PreViewer, OAUTH),
    ("oauth/scopes.rs", "grantable", 3, PreViewer, OAUTH),
    ("oauth/token.rs", "burn_refresh_token", 1, PreViewer, OAUTH),
    ("oauth/token.rs", "consume_assertion_nonce", 1, PreViewer, OAUTH),
    ("oauth/token.rs", "handle_authorization_code", 5, PreViewer, OAUTH),
    ("oauth/token.rs", "handle_client_credentials", 1, PreViewer, OAUTH),
    ("oauth/token.rs", "handle_elevate_grant", 4, PreViewer, OAUTH),
    ("oauth/token.rs", "handle_external_grant", 1, PreViewer, OAUTH),
    ("oauth/token.rs", "handle_refresh_token", 6, PreViewer, OAUTH),
    ("oauth/token.rs", "materialise_principal_agent", 3, PreViewer,
        "resolves or mints the client's agent, its link and its personal group at token time, before any viewer exists; every one of those writes is a SECURITY DEFINER function, because row security refuses them to the session itself"),
    ("oauth/token.rs", "record_v1_assertion", 1, PreViewer, OAUTH),
    ("oauth/token.rs", "refuse_non_verifier_agent_key", 1, PreViewer, OAUTH),
    ("oauth/token.rs", "refuse_operated_agent", 1, PreViewer, OAUTH),
    ("oauth/token_exchange.rs", "handle_token_exchange_grant", 1, PreViewer, OAUTH),
    ("routes/admin.rs", "approve_client", 2, ReadsBeforeTheStamp,
        "writes nothing: it reads the admin-scope switch and then answers 501"),
    ("routes/admin.rs", "register_entity_type", 3, NoRowSecurity,
        "`entity_types` is an instance-wide registry with no tenancy columns, and the route needs an instance-admin scope"),
    ("routes/agent_keys.rs", "list_agent_keys", 1, ReadOnly,
        "GET: `agent_keys` holds public keys and has no row security"),
    ("routes/belief.rs", "submit_evidence", 17, NoRowSecurity,
        "the alias serves reads and the best-effort `events` inserts after the commit; `events` has no row security, and every other write is on a stamped transaction"),
    ("routes/claims.rs", "create_claim_core", 4, ReadsBeforeTheStamp,
        "reads the author's row, resolves the write's visibility through SECURITY DEFINER functions for the author, and re-resolves the viewer when that minted its home group; the claim and its edges are written on `begin_claim_write`"),
    ("routes/elevate.rs", "anchored", 2, PreViewer, CEREMONY),
    ("routes/elevate.rs", "ceremony_conn", 1, PreViewer, CEREMONY),
    ("routes/elevate.rs", "enroll_anchor_challenge", 2, PreViewer, CEREMONY),
    ("routes/elevate.rs", "enroll_anchor_finish", 2, PreViewer, CEREMONY),
    ("routes/elevate.rs", "enroll_challenge", 2, PreViewer, CEREMONY),
    ("routes/elevate.rs", "enroll_finish", 3, PreViewer, CEREMONY),
    ("routes/elevate.rs", "live", 2, PreViewer, CEREMONY),
    ("routes/elevate.rs", "pending_of", 2, PreViewer, CEREMONY),
    ("routes/events.rs", "create_event", 2, NoRowSecurity,
        "`events` has no row security; readers are filtered by payload, and `no_unscoped_pool.rs` says why this file must not be converted"),
    ("routes/events.rs", "graph_snapshot", 2, ReadOnly,
        "GET: `events` has no row security; `EventRepository::list_query` applies the viewer to each payload"),
    ("routes/events.rs", "list_events", 1, ReadOnly,
        "GET: `events` has no row security; `EventRepository::list_query` applies the viewer to each payload"),
    ("routes/hypothesis.rs", "create_hypothesis", 4, ReadsBeforeTheStamp,
        "resolves the author's default owner group through a SECURITY DEFINER function, which may mint it; the write is stamped with a viewer that holds that group"),
    ("routes/papers.rs", "create_paper", 1, ReadsBeforeTheStamp,
        "resolves the caller's home group through a SECURITY DEFINER function, which may mint it; the write is stamped"),
    ("routes/policies.rs", "create_challenge", 2, ReadsBeforeTheStamp,
        "resolves the registered system agent and its home group, the author and the owner of the challenge; the write is stamped with the caller's viewer"),
    ("routes/policies.rs", "get_challenge", 1, ReadOnly,
        "GET: reads one policy challenge, a public claim, by id"),
    ("routes/submit.rs", "persist_packet", 8, ReadsBeforeTheStamp,
        "reads the author's row, checks that the caller may name it, and resolves the write's visibility for it; the packet is written on `begin_claim_write`"),
    ("routes/submit.rs", "validate_packet", 2, ReadsBeforeTheStamp,
        "reads the signing agent's public key to verify the packet, before anything is written; `agents` is readable by every session"),
    ("routes/webhooks.rs", "delete_webhook", 2, NoRowSecurity,
        "`webhook_subscriptions` has no row security: the statement names the owning agent, and `no_unscoped_pool.rs` says why this file must not be converted"),
    ("routes/webhooks.rs", "register_webhook", 1, NoRowSecurity,
        "`webhook_subscriptions` has no row security: the row names the owning agent, and `no_unscoped_pool.rs` says why this file must not be converted"),
    ("state.rs", "<item>", 1, Wiring,
        "the declaration of the `AppState` field itself"),
    ("state.rs", "admin_scope_posture", 1, PreViewer,
        "reads the admin-scope switch for the token layer; an instance setting, no tenancy"),
    ("state.rs", "assert_rls_posture", 1, Wiring, POSTURE),
    ("state.rs", "assert_tenancy_triggers_armed", 1, Wiring, POSTURE),
    ("state.rs", "begin_claim_write", 2, Wiring,
        "the fallback for a state built WITHOUT a scoped pool (test fixtures only: the server always builds one)"),
    ("state.rs", "load_entity_type_cache", 1, Wiring,
        "boot: loads the instance-wide entity-type registry, which has no tenancy columns"),
    ("state.rs", "new", 2, Wiring,
        "builds the state"),
    ("state.rs", "probe_rls_posture", 1, Wiring, POSTURE),
    ("state.rs", "rls_canary_visible", 2, Wiring, POSTURE),
    ("state.rs", "warn_on_privileged_connection", 1, Wiring, POSTURE),
    ("state.rs", "with_db", 3, Wiring,
        "builds the state"),
    ("state.rs", "with_db_and_propagation_config", 3, Wiring,
        "builds the state"),
    ("state.rs", "with_scoped_pool", 3, Wiring,
        "builds the state"),
    ("tenancy_gauge.rs", "sample_canary", 1, ReadOnly, POSTURE),
];

/// The sum of the register. It only falls.
const HIGH_WATER: usize = 165;

fn src_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn rust_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read_dir") {
            let p = entry.expect("dir entry").path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|e| e == "rs") {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

/// Blank out comments and the CONTENTS of string and char literals with
/// spaces, keeping every newline and every byte offset.
///
/// Strings first-class, not after comments: a `"https://…"` literal holds a
/// `//`, and a comment stripper that does not know about strings cuts the rest
/// of that line. Raw strings (`r"…"`, `r#"…"#`) and byte strings are handled;
/// a lifetime (`'a`) is told from a char literal (`'a'`, `'\n'`).
fn sanitize(src: &str) -> String {
    let b: Vec<char> = src.chars().collect();
    let mut out: Vec<char> = b.clone();
    let blank = |out: &mut Vec<char>, from: usize, to: usize| {
        for c in out.iter_mut().take(to).skip(from) {
            if *c != '\n' {
                *c = ' ';
            }
        }
    };
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let next = b.get(i + 1).copied();
        if c == '/' && next == Some('/') {
            let start = i;
            while i < b.len() && b[i] != '\n' {
                i += 1;
            }
            blank(&mut out, start, i);
        } else if c == '/' && next == Some('*') {
            let start = i;
            let mut depth = 1;
            i += 2;
            while i < b.len() && depth > 0 {
                if b[i] == '/' && b.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if b[i] == '*' && b.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            blank(&mut out, start, i);
        } else if (c == 'r' || (c == 'b' && next == Some('r')))
            && (i == 0 || !(b[i - 1].is_alphanumeric() || b[i - 1] == '_'))
            && {
                let mut j = i + if c == 'b' { 2 } else { 1 };
                while b.get(j) == Some(&'#') {
                    j += 1;
                }
                b.get(j) == Some(&'"')
            }
        {
            let mut j = i + if c == 'b' { 2 } else { 1 };
            let mut hashes = 0;
            while b[j] == '#' {
                hashes += 1;
                j += 1;
            }
            let body = j + 1;
            let mut k = body;
            'scan: while k < b.len() {
                if b[k] == '"' && (0..hashes).all(|h| b.get(k + 1 + h) == Some(&'#')) {
                    break 'scan;
                }
                k += 1;
            }
            blank(&mut out, body, k);
            i = k + 1 + hashes;
        } else if c == '"' {
            let body = i + 1;
            let mut k = body;
            while k < b.len() && b[k] != '"' {
                if b[k] == '\\' {
                    k += 1;
                }
                k += 1;
            }
            blank(&mut out, body, k);
            i = k + 1;
        } else if c == '\'' {
            if next == Some('\\') {
                // Past the escaped character itself, so `'\''` ends at its
                // fourth character rather than its third.
                let mut k = i + 3;
                while k < b.len() && b[k] != '\'' {
                    k += 1;
                }
                blank(&mut out, i + 1, k);
                i = k + 1;
            } else if b.get(i + 2) == Some(&'\'') {
                blank(&mut out, i + 1, i + 2);
                i += 3;
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    out.into_iter().collect()
}

/// Index of the brace closing the one at `open`.
fn matching_brace(b: &[char], open: usize) -> usize {
    let mut depth = 0usize;
    for (k, c) in b.iter().enumerate().skip(open) {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return k;
                }
            }
            _ => {}
        }
    }
    b.len()
}

/// Blank every item gated on `#[cfg(test)]` (or `cfg(all(test, …))`): the
/// attribute up to the end of the item it decorates.
fn blank_test_items(s: &str) -> String {
    let mut b: Vec<char> = s.chars().collect();
    let text: String = b.iter().collect();
    let mut starts: Vec<usize> = Vec::new();
    for pat in ["#[cfg(test)]", "#[cfg(all(test"] {
        for (byte, _) in text.match_indices(pat) {
            starts.push(text[..byte].chars().count());
        }
    }
    starts.sort_unstable();
    for start in starts {
        if b[start] == ' ' {
            continue; // already blanked by an enclosing test item
        }
        let mut k = start;
        while k < b.len() && b[k] != '{' && b[k] != ';' {
            k += 1;
        }
        let end = if k < b.len() && b[k] == '{' {
            matching_brace(&b, k)
        } else {
            k
        };
        let len = b.len();
        for c in b.iter_mut().take((end + 1).min(len)).skip(start) {
            if *c != '\n' {
                *c = ' ';
            }
        }
    }
    b.into_iter().collect()
}

fn is_ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// A function's name, its extent (from the end of its name to the end of its
/// body) and where its body opens.
struct FnSpan {
    name: String,
    extent: (usize, usize),
    body: usize,
}

fn fn_spans(b: &[char]) -> Vec<FnSpan> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 3 < b.len() {
        let at_fn =
            b[i] == 'f' && b[i + 1] == 'n' && b[i + 2] == ' ' && (i == 0 || !is_ident(b[i - 1]));
        if !at_fn {
            i += 1;
            continue;
        }
        let mut j = i + 3;
        let name: String = b[j..].iter().take_while(|c| is_ident(**c)).collect();
        j += name.len();
        if name.is_empty() {
            i += 1;
            continue;
        }
        // The body opens at the first `{` outside parens/brackets/angles, unless
        // a `;` comes first (a declaration with no body).
        let mut depth = 0i32;
        let mut k = j;
        let mut open = None;
        while k < b.len() {
            match b[k] {
                '(' | '[' => depth += 1,
                ')' | ']' => depth -= 1,
                '{' if depth == 0 => {
                    open = Some(k);
                    break;
                }
                ';' if depth == 0 => break,
                _ => {}
            }
            k += 1;
        }
        if let Some(open) = open {
            out.push(FnSpan {
                name,
                extent: (j, matching_brace(b, open)),
                body: open,
            });
        }
        i = j;
    }
    out
}

/// The innermost function whose signature or body contains `at`.
fn enclosing(spans: &[FnSpan], at: usize) -> Option<&FnSpan> {
    spans
        .iter()
        .filter(|s| s.extent.0 <= at && at <= s.extent.1)
        .min_by_key(|s| s.extent.1 - s.extent.0)
}

/// The end of the call whose argument list opens at `at`; `at` itself when no
/// list opens there (the function named as a value).
fn call_end(b: &[char], at: usize) -> usize {
    if b.get(at) != Some(&'(') {
        return at;
    }
    let mut depth = 0usize;
    for (k, c) in b.iter().enumerate().skip(at) {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            return k + 1;
        }
    }
    b.len()
}

/// Whether the identifier `word` starts at `at`.
fn ident_at(b: &[char], at: usize, word: &[char]) -> bool {
    b.len() >= at + word.len()
        && b[at..at + word.len()] == *word
        && (at == 0 || !is_ident(b[at - 1]))
        && !b.get(at + word.len()).is_some_and(|c| is_ident(*c))
}

/// The local a `let` statement binds from the site (or alias use) at
/// `[at, end)`, when it binds the pool itself, something borrowed from it by a
/// method (`.acquire()`, `.begin()`, `.clone()`) or an object built over it
/// (`Repo::new(..)`). A `let` that binds a CALL's result (`Repo::list(pool)`)
/// binds rows, not the pool.
fn alias_bound(b: &[char], at: usize, end: usize) -> Option<(Vec<char>, usize)> {
    let start = b[..at]
        .iter()
        .rposition(|c| matches!(c, ';' | '{' | '}'))
        .map_or(0, |p| p + 1);
    let stmt: String = b[start..at].iter().collect();
    let rest = stmt.trim().strip_prefix("let ")?;
    let (pattern, rhs) = rest.split_once('=')?;
    let name = pattern.split(':').next()?.trim();
    let name = name.strip_prefix("mut ").unwrap_or(name).trim();
    if name.is_empty() || !name.chars().all(is_ident) {
        return None;
    }
    // Before the site: nothing but a receiver path, or a constructor call.
    let before = rhs.trim();
    let receiver = before.trim_start_matches('&').trim_start();
    let receiver = match receiver.rfind("::new(") {
        Some(p) if receiver[..p].chars().all(|c| is_ident(c) || c == ':') => receiver
            [p + "::new(".len()..]
            .trim_start_matches('&')
            .trim(),
        _ => receiver,
    };
    let is_path = receiver
        .chars()
        .all(|c| is_ident(c) || c == '.' || c == ':' || c.is_whitespace());
    let after = b[end..].iter().find(|c| !c.is_whitespace())?;
    if !is_path || !matches!(after, ';' | '.' | ')') {
        return None;
    }
    // The binding is in scope after its own statement.
    let mut depth = 0i32;
    let close = (end..b.len()).find(|k| {
        match b[*k] {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            _ => {}
        }
        b[*k] == ';' && depth <= 0
    })?;
    Some((name.chars().collect(), close))
}

/// The sites of `AppState`'s pool in one file's blanked text, start to end.
fn state_pool_sites(b: &[char], spans: &[FnSpan]) -> BTreeMap<usize, usize> {
    let field: Vec<char> = "db_pool".chars().collect();
    let inner: Vec<char> = ".inner()".chars().collect();
    let inner_path: Vec<char> = "ScopedPool::inner".chars().collect();
    let mut work: Vec<(usize, usize)> = Vec::new();
    for at in 0..b.len() {
        if ident_at(b, at, &field) {
            work.push((at, at + field.len()));
        } else if b[at..].starts_with(&inner) {
            work.push((at, at + inner.len()));
        } else if ident_at(b, at, &inner_path) {
            work.push((at, call_end(b, at + inner_path.len())));
        }
    }
    with_aliases(b, spans, work)
}

/// The sites of `work`, and each use of a local bound from one of them.
fn with_aliases(
    b: &[char],
    spans: &[FnSpan],
    mut work: Vec<(usize, usize)>,
) -> BTreeMap<usize, usize> {
    let mut sites = BTreeMap::new();
    while let Some((at, end)) = work.pop() {
        if sites.contains_key(&at) {
            continue;
        }
        sites.insert(at, end);
        let Some(span) = enclosing(spans, at) else {
            continue;
        };
        let Some((alias, from)) = alias_bound(b, at, end) else {
            continue;
        };
        for k in from..span.extent.1 {
            if ident_at(b, k, &alias) && b[k - 1] != '.' {
                work.push((k, k + alias.len()));
            }
        }
    }
    sites
}

/// `(file, function) -> sites` of one file's text, added to `found`.
fn scan_text(rel: &str, src: &str, found: &mut BTreeMap<(String, String), usize>) {
    let b: Vec<char> = blank_test_items(&sanitize(src)).chars().collect();
    let spans = fn_spans(&b);
    for at in state_pool_sites(&b, &spans).into_keys() {
        let name = enclosing(&spans, at).map_or("<item>", |s| s.name.as_str());
        *found
            .entry((rel.to_string(), name.to_string()))
            .or_insert(0) += 1;
    }
}

/// [`all_sources`] without `src/bin/`.
fn sources() -> Vec<(String, String)> {
    let mut all = all_sources();
    all.retain(|(rel, _)| !rel.starts_with("bin/"));
    all
}

/// `(path under src/, text)` of every production source file: not a file
/// declared `#[cfg(test)] mod name;`.
fn all_sources() -> Vec<(String, String)> {
    let root = src_root();
    let mut tests: BTreeSet<PathBuf> = BTreeSet::new();
    let mut out = Vec::new();
    for path in rust_files(&root) {
        let src = std::fs::read_to_string(&path).expect("read source");
        let lines: Vec<&str> = src.lines().map(str::trim).collect();
        for pair in lines.windows(2) {
            if !pair[0].starts_with("#[cfg(test)]") && !pair[0].starts_with("#[cfg(all(test") {
                continue;
            }
            if let Some(name) = pair[1]
                .strip_prefix("mod ")
                .and_then(|r| r.strip_suffix(';'))
            {
                let dir = path.parent().expect("a parent directory");
                tests.insert(dir.join(format!("{name}.rs")));
            }
        }
        out.push((path, src));
    }
    out.into_iter()
        .filter(|(p, _)| !tests.contains(p))
        .map(|(p, src)| {
            let rel = p.strip_prefix(&root).expect("under src");
            (rel.to_string_lossy().replace('\\', "/"), src)
        })
        .collect()
}

fn measure(sources: &[(String, String)]) -> BTreeMap<(String, String), usize> {
    let mut found = BTreeMap::new();
    for (rel, src) in sources {
        scan_text(rel, src, &mut found);
    }
    found
}

/// Every difference between what was measured and [`REGISTER`].
fn differences(measured: &BTreeMap<(String, String), usize>) -> Vec<String> {
    let registered: BTreeMap<(String, String), usize> = REGISTER
        .iter()
        .map(|(f, n, c, _, _)| (((*f).to_string(), (*n).to_string()), *c))
        .collect();
    let mut out = Vec::new();
    for ((file, func), n) in measured {
        match registered.get(&(file.clone(), func.clone())) {
            None => out.push(format!("NEW {file}::{func} = {n}")),
            Some(r) if r != n => {
                out.push(format!(
                    "CHANGED {file}::{func}: recorded {r}, measured {n}"
                ));
            }
            _ => {}
        }
    }
    for ((file, func), r) in &registered {
        if !measured.contains_key(&(file.clone(), func.clone())) {
            out.push(format!("GONE {file}::{func} (recorded {r})"));
        }
    }
    out
}

/// The last path segment of every handler routed under a mutating method:
/// `post(claims::create_claim)`, `.delete(remove)`.
fn mutating_handlers(sources: &[(String, String)]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for (_, src) in sources {
        let text = blank_test_items(&sanitize(src));
        for method in ["post", "put", "patch", "delete"] {
            let needle = format!("{method}(");
            for (at, _) in text.match_indices(&needle) {
                if text[..at].chars().next_back().is_some_and(is_ident) {
                    continue;
                }
                let arg: String = text[at + needle.len()..]
                    .trim_start()
                    .chars()
                    .take_while(|c| is_ident(*c) || *c == ':')
                    .collect();
                if let Some(name) = arg.rsplit("::").next().filter(|n| !n.is_empty()) {
                    out.insert(name.to_string());
                }
            }
        }
    }
    out
}

/// **The lint.** What reaches the raw pool is exactly the register.
#[test]
fn the_raw_pool_register_is_exactly_what_was_measured() {
    let found = differences(&measure(&sources()));
    assert!(
        found.is_empty(),
        "\nThe functions of epigraph-api that reach the raw pool changed:\n  {}\n\n\
         * NEW: write on `AppState::write_as(&viewer, ..)` and read on `AppState::read_as`. \
           Register the function only when it cannot be stamped, with the class and the reason.\n\
         * CHANGED upward: a registered function gained a use of the raw pool. The same rule \
           applies to that use.\n\
         * CHANGED downward / GONE: lower or delete the row, and lower HIGH_WATER.\n",
        found.join("\n  ")
    );
}

#[test]
fn the_register_only_shrinks_and_every_row_says_why() {
    let total: usize = REGISTER.iter().map(|(_, _, c, _, _)| *c).sum();
    assert_eq!(
        total, HIGH_WATER,
        "lower HIGH_WATER with the rows; never raise it"
    );
    let mut keys = BTreeSet::new();
    for (file, func, count, _, reason) in REGISTER {
        assert!(*count > 0, "{file}::{func}: delete a row at zero");
        assert!(keys.insert((file, func)), "{file}::{func} appears twice");
        assert!(
            reason.len() >= 16,
            "{file}::{func} needs a reason: {reason}"
        );
    }
    let to_convert: Vec<&str> = REGISTER
        .iter()
        .filter(|(_, _, _, class, _)| *class == ToConvert)
        .map(|(_, func, _, _, _)| *func)
        .collect();
    // Empty once that conversion lands.
    assert!(
        to_convert.iter().all(|f| *f == "revoke_claim_signature"),
        "{to_convert:?}: convert a write to a table with row security; do not register it"
    );
}

/// A handler routed under POST, PUT, PATCH or DELETE cannot claim a read-only
/// entry.
#[test]
fn a_mutating_handler_holds_no_read_only_entry() {
    let handlers = mutating_handlers(&sources());
    assert!(
        handlers.len() > 50 && handlers.contains("create_claim"),
        "the route scan found {} mutating handlers",
        handlers.len()
    );
    for (file, func, _, class, _) in REGISTER {
        assert!(
            *class != ReadOnly || !handlers.contains(*func),
            "{file}::{func} is routed under a mutating method but registered ReadOnly"
        );
    }
}

/// Planted violations, beside the real tree, each reported by name: a write in
/// the handler, through an alias, through a helper in the same file, through a
/// helper in another file, and one more use in a function already registered.
#[test]
fn a_planted_violation_is_reported() {
    let clean = sources();
    let report = |rel: &str, text: &str| {
        let mut tree = clean.clone();
        match tree.iter_mut().find(|(r, _)| r == rel) {
            Some((_, src)) => src.push_str(text),
            None => tree.push((rel.to_string(), text.to_string())),
        }
        let before = differences(&measure(&clean));
        let mut found = differences(&measure(&tree));
        found.retain(|d| !before.contains(d));
        found
    };
    assert_eq!(
        report(
            "routes/planted.rs",
            "pub async fn put_it(State(state): State<AppState>) {\n\
                 Repo::update(&state.db_pool, 1).await;\n}\n",
        ),
        ["NEW routes/planted.rs::put_it = 1"],
        "directly"
    );
    assert_eq!(
        report(
            "routes/planted.rs",
            "pub async fn put_it(State(state): State<AppState>) {\n\
                 let pool = &state.db_pool;\n\
                 let mut tx = pool.begin().await?;\n\
                 Repo::update(&mut tx, 1).await?;\n\
                 tx.commit().await?;\n}\n",
        ),
        ["NEW routes/planted.rs::put_it = 4"],
        "through an alias and a transaction begun on it"
    );
    assert_eq!(
        report(
            "routes/community.rs",
            "\npub async fn put_it(State(state): State<AppState>) { store_it(&state).await }\n\
             async fn store_it(state: &AppState) { Repo::update(&state.db_pool, 1).await; }\n",
        ),
        ["NEW routes/community.rs::store_it = 1"],
        "through a helper in the handler's file"
    );
    assert_eq!(
        report(
            "planted_helpers.rs",
            "pub async fn store_it(AppState { db_pool, .. }: &AppState) { write(db_pool).await }\n",
        ),
        ["NEW planted_helpers.rs::store_it = 2"],
        "through a helper elsewhere that destructures the state"
    );
    assert_eq!(
        report(
            "planted_helpers.rs",
            "pub async fn store_it(s: &ScopedPool) { let p = s.inner().clone(); write(&p).await }\n",
        ),
        ["NEW planted_helpers.rs::store_it = 2"],
        "through the scoped pool's raw pool"
    );
    assert_eq!(
        report(
            "planted_helpers.rs",
            "pub async fn store_it(s: &S) {\n\
                 let p = epigraph_db::ScopedPool::inner(&s.scoped);\n\
                 write(p).await\n}\n",
        ),
        ["NEW planted_helpers.rs::store_it = 2"],
        "through the scoped pool's raw pool, the accessor named by path"
    );
    let changed = {
        let mut tree = clean.clone();
        let (_, src) = tree
            .iter_mut()
            .find(|(r, _)| r == "routes/claims.rs")
            .expect("claims.rs");
        let head = src
            .find("async fn create_claim_core(")
            .expect("create_claim_core");
        let read = head
            + src[head..]
                .find("&state.db_pool,")
                .expect("its author read");
        let stmt = read
            - src[..read]
                .chars()
                .rev()
                .position(|c| c == ';')
                .expect("a statement");
        src.insert_str(stmt, "\nRepo::update(&state.db_pool, 1).await;\n");
        differences(&measure(&tree))
    };
    assert!(
        changed
            .iter()
            .any(|d| d.starts_with("CHANGED routes/claims.rs::create_claim_core")),
        "one more use in a registered function: {changed:?}"
    );
}

/// The scanner's arms, on a fixture: comments, literals and test items are no
/// sites, a call's result is no alias, a shadowing name elsewhere is no use.
#[test]
fn the_scanner_arms_are_calibrated() {
    let fixture = r##"
/// A doc comment naming `state.db_pool` is not a site.
fn commented(state: &S) {
    // nor is state.db_pool here
    let url = "https://example.org/a//b state.db_pool";
    let raw = r#"state.db_pool"#;
    real(&state.db_pool);
}
fn aliased(state: &S) {
    let pool: &PgPool = &state.db_pool;
    one(pool);
    two(pool, pool);
    not_it(pool_x, other.pool);
}
fn rows_are_no_alias(state: &S) {
    let rows = Repo::list(&state.db_pool).await;
    use_rows(rows);
}
fn built(state: &S) {
    let repo = MatchCandidateRepo::new(state.db_pool.clone());
    repo.get(1);
    drop(repo);
}
fn acquired(state: &S) {
    let mut conn = state
        .db_pool
        .acquire()
        .await
        .map_err(|e| { log(e); e })?;
    write(&mut conn);
}
fn unrelated(pool: &PgPool) { write(pool) }
#[cfg(test)]
mod tests {
    fn hidden(state: &S) { real(&state.db_pool); }
}
fn after_tests(srv: &S) { srv.db_pool.clone(); }
"##;
    let mut found = BTreeMap::new();
    scan_text("f.rs", fixture, &mut found);
    let got: Vec<(&str, usize)> = found.iter().map(|((_, n), c)| (n.as_str(), *c)).collect();
    assert_eq!(
        got,
        [
            ("acquired", 2),
            ("after_tests", 1),
            ("aliased", 4),
            ("built", 3),
            ("commented", 1),
            ("rows_are_no_alias", 1),
        ]
    );
}
