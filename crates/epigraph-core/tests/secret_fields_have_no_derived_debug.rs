//! A type that holds a secret does not derive `Debug`, and a span records no
//! credential.
//!
//! The rule: under `crates/*/src` and `services/*/src`, a `struct` or `enum`
//! that derives `Debug` has no text or byte field (or one-value enum variant)
//! whose name says it is a secret ([`SECRET_NAME_ENDINGS`]). Such a type either
//! has no `Debug` at all, which is enough for a clap argument struct, or writes
//! `Debug` by hand with `"<redacted>"` in the field's place (see
//! `epigraph-api/src/routes/elevation.rs::CreateTicketResponse`) and has a test
//! that formats it with a marker value.
//!
//! In the same directories, an `#[instrument]` function skips every argument
//! (`skip(..)` or `skip_all`) whose name ends like a secret or is in
//! [`SPAN_CREDENTIALS`], and every connection-options argument. A `tracing`
//! macro shows the id of a passkey or elevation ceremony ([`CEREMONY_IDS`]) only
//! as its `epigraph_crypto::log_tag`.
//!
//! A field or argument whose name ends like a secret and is not one is
//! registered in [`NOT_SECRET`] with the reason; an entry that no longer
//! matches fails.
//!
//! Limits. The scan is textual and adds no dependency. It does not see:
//! - by NAME: a field whose name does not end like [`SECRET_NAME_ENDINGS`]
//!   (`value`, `code`, `state`, a plural, `token_value`);
//! - by TYPE: a field whose type does not spell `String`, `str` or `u8` (a type
//!   alias, a generic `T`, `OsString`, `HeaderValue`, `Bytes`, a JSON value, a
//!   nested struct);
//! - other printers: a hand-written `Debug`, a `tracing` macro's field (except
//!   a ceremony id, see [`CEREMONY_IDS`]; not one inside the message text), an
//!   `#[instrument(fields(..))]` expression, or an argument that holds a
//!   credential under another name (`id`);
//! - test directories.
//!
//! CI selection: declared in `.github/scripts/test-shard.py` (WALKERS).

use std::path::{Path, PathBuf};

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

/// Endings of a field or variant name, lowercased and without underscores,
/// that name a secret.
const SECRET_NAME_ENDINGS: &[&str] = &[
    "secret",
    "token",
    "bearer",
    "password",
    "passphrase",
    "apikey",
    "privatekey",
    "signingkey",
    "secretkey",
    "encryptionkey",
    "agentkey",
    "basekey",
    "basekeyhex",
    "epochkey",
    "databaseurl",
    "dburl",
    "dsn",
    "verifier",
    "assertion",
    "ticket",
];

/// Argument names that are a credential in a span: the id in a ceremony's URL
/// (`epigraph-api/src/serving.rs::loggable_path` masks it), an authorization
/// code, a challenge. With `Uuid` for the ids: an `act: &str` is an act's name.
const SPAN_CREDENTIALS: &[(&str, &str)] = &[
    ("enrollment", "Uuid"),
    ("act", "Uuid"),
    ("admin_act", "Uuid"),
    ("session", "Uuid"),
    ("elv", "Uuid"),
    ("code", ""),
    ("challenge", ""),
];

/// A `tracing` field, or the last part of the value it shows, that names the
/// id of a passkey or elevation ceremony. A log line shows such an id only
/// through `epigraph_crypto::log_tag`.
const CEREMONY_IDS: &[&str] = &[
    "ticket",
    "ticket_id",
    "session",
    "session_id",
    "elv",
    "elevation",
    "elevation_id",
    "elevation_claim",
    "act",
    "act_id",
    "admin_act",
    "enrollment",
    "enrollment_id",
    "anchored_by",
];

/// The macros of `tracing` that take fields.
const TRACING_MACROS: &[&str] = &[
    "trace",
    "debug",
    "info",
    "warn",
    "error",
    "event",
    "span",
    "trace_span",
    "debug_span",
    "info_span",
    "warn_span",
    "error_span",
];

/// (file, type or function, field, variant or argument, why it is not a
/// secret).
const NOT_SECRET: &[(&str, &str, &str, &str)] = &[
    (
        "crates/epigraph-api/src/boot.rs",
        "BootRefusal",
        "MaintenanceDsn",
        "the refusal's fixed text, not a connection string",
    ),
    (
        "crates/epigraph-api/src/boot.rs",
        "BootRefusal",
        "MigrationDsn",
        "why no migration DSN is usable (it names the variables), not a connection string",
    ),
    (
        "crates/epigraph-api/src/oauth/providers/traits.rs",
        "ProviderError",
        "InvalidAssertion",
        "the reason an assertion was refused, not the assertion",
    ),
    (
        "crates/epigraph-mcp/src/tools/claim_ids.rs",
        "Citation",
        "token",
        "a word of the linted text that looks like a claim id",
    ),
    (
        "crates/epigraph-db/src/repos/elevation_ceremony.rs",
        "record_standing_refusal",
        "code",
        "the refusal's code, a fixed word of the audit row",
    ),
];

/// `src` with comments, string literals and char literals replaced by spaces
/// (newlines kept), so brackets and names in them are not read as code.
fn blank_non_code(src: &str) -> Vec<char> {
    let s: Vec<char> = src.chars().collect();
    let mut out = s.clone();
    let at = |i: usize| s.get(i).copied().unwrap_or('\0');
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    let mut i = 0;
    while i < s.len() {
        let start = i;
        if at(i) == '/' && at(i + 1) == '/' {
            while i < s.len() && s[i] != '\n' {
                i += 1;
            }
        } else if at(i) == '/' && at(i + 1) == '*' {
            let mut depth = 1;
            i += 2;
            while i < s.len() && depth > 0 {
                match (s[i], at(i + 1)) {
                    ('/', '*') => (depth, i) = (depth + 1, i + 2),
                    ('*', '/') => (depth, i) = (depth - 1, i + 2),
                    _ => i += 1,
                }
            }
        } else if at(i) == 'r'
            && matches!(at(i + 1), '"' | '#')
            && (i == 0 || !ident(s[i - 1]) || (s[i - 1] == 'b' && (i < 2 || !ident(s[i - 2]))))
        {
            let mut hashes = 0;
            while at(i + 1 + hashes) == '#' {
                hashes += 1;
            }
            if at(i + 1 + hashes) != '"' {
                // A raw identifier (`r#type`).
                i += 1;
                continue;
            }
            i += 2 + hashes;
            while i < s.len() && !(s[i] == '"' && (1..=hashes).all(|h| at(i + h) == '#')) {
                i += 1;
            }
            i += 1 + hashes;
        } else if at(i) == '"' {
            i += 1;
            while i < s.len() && s[i] != '"' {
                i += if s[i] == '\\' { 2 } else { 1 };
            }
            i += 1;
        } else if at(i) == '\'' && (at(i + 1) == '\\' || at(i + 2) == '\'') {
            // A char literal; `'a` without a closing quote is a lifetime.
            i += if at(i + 1) == '\\' { 3 } else { 2 };
            while i < s.len() && s[i] != '\'' {
                i += 1;
            }
            i += 1;
        } else {
            i += 1;
            continue;
        }
        i = i.min(s.len());
        for c in &mut out[start..i] {
            if *c != '\n' {
                *c = ' ';
            }
        }
    }
    out
}

/// The index just after the bracket that closes the one at `open`.
fn after_close(s: &[char], open: usize) -> usize {
    let mut depth = 0;
    for (i, c) in s.iter().enumerate().skip(open) {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                depth -= 1;
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
    }
    s.len()
}

/// The words (identifiers) of `s`.
fn words(s: &[char]) -> Vec<String> {
    s.split(|c| !(c.is_alphanumeric() || *c == '_'))
        .filter(|w| !w.is_empty())
        .map(|w| w.iter().collect())
        .collect()
}

/// `s` split at its top-level commas (`<` and `>` count as brackets, the `>`
/// of `->` does not).
fn split_commas(s: &[char]) -> Vec<&[char]> {
    let (mut depth, mut from, mut parts) = (0, 0, Vec::new());
    for (i, c) in s.iter().enumerate() {
        match c {
            '(' | '[' | '{' | '<' => depth += 1,
            '>' if i > 0 && s[i - 1] == '-' => {}
            ')' | ']' | '}' | '>' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(&s[from..i]);
                from = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&s[from..]);
    parts
}

/// Does `name` end like a secret?
fn named_like_a_secret(name: &str) -> bool {
    let n = name.replace('_', "").to_lowercase();
    SECRET_NAME_ENDINGS.iter().any(|e| n.ends_with(e))
}

/// Is `name: ty` (or `Name(ty)`) secret text or bytes by the rule above?
fn is_secret(name: &str, ty: &[char]) -> bool {
    named_like_a_secret(name)
        && words(ty)
            .iter()
            .any(|w| matches!(w.as_str(), "String" | "str" | "u8"))
}

/// `s` without the whitespace and `#[...]` attributes it starts with.
fn skip_attributes(mut s: &[char]) -> &[char] {
    loop {
        while s.first().is_some_and(|c| c.is_whitespace()) {
            s = &s[1..];
        }
        if s.first() != Some(&'#') {
            return s;
        }
        s = &s[after_close(s, 1)..];
    }
}

/// `part` without a leading `pub` or `pub(...)`.
fn skip_visibility(part: &[char]) -> &[char] {
    if !part.starts_with(&['p', 'u', 'b']) || part.get(3).is_some_and(|c| c.is_alphanumeric()) {
        return part;
    }
    let rest = skip_attributes(&part[3..]);
    match rest.first() {
        Some('(') => skip_attributes(&rest[after_close(rest, 0)..]),
        _ => rest,
    }
}

/// Push the secret members of a struct's or enum's body.
fn secret_members(body: &[char], out: &mut Vec<String>) {
    for part in split_commas(body) {
        let part = skip_visibility(skip_attributes(part));
        // A member is `name: Type`, `Variant(Type)`, `Variant { .. }` or `Variant`.
        let Some(sep) = part.iter().position(|c| matches!(c, ':' | '(' | '{')) else {
            continue;
        };
        if part[sep] == '{' {
            secret_members(&part[sep + 1..after_close(part, sep) - 1], out);
            continue;
        }
        let name = words(&part[..sep]).pop().unwrap_or_default();
        if is_secret(&name, &part[sep + 1..]) {
            out.push(name);
        }
    }
}

/// `(type, member)` of every secret member of a type in `src` that derives
/// `Debug`, and how many types deriving `Debug` were read.
fn scan(src: &str) -> (Vec<(String, String)>, usize) {
    let s = blank_non_code(src);
    let (mut hits, mut seen, mut i) = (Vec::new(), 0, 0);
    while i < s.len() {
        if s[i] != '#' || s.get(i + 1) != Some(&'[') {
            i += 1;
            continue;
        }
        // Every attribute of one item, then the item.
        let mut derives_debug = false;
        while s.get(i) == Some(&'#') && s.get(i + 1) == Some(&'[') {
            let end = after_close(&s, i + 1);
            let attr = words(&s[i..end]);
            derives_debug |=
                attr.iter().any(|w| w == "derive") && attr.iter().any(|w| w == "Debug");
            i = end;
            while s.get(i).is_some_and(|c| c.is_whitespace()) {
                i += 1;
            }
        }
        if !derives_debug {
            continue;
        }
        let rest = &s[i..];
        let Some(open) = rest.iter().position(|c| matches!(c, '{' | ';')) else {
            continue;
        };
        let head = words(&rest[..open]);
        let Some(k) = head.iter().position(|w| w == "struct" || w == "enum") else {
            continue;
        };
        let name = head.get(k + 1).cloned().unwrap_or_default();
        seen += 1;
        if rest[open] == '{' {
            let end = after_close(rest, open);
            let mut members = Vec::new();
            secret_members(&rest[open + 1..end - 1], &mut members);
            hits.extend(members.into_iter().map(|m| (name.clone(), m)));
        } else if is_secret(&name, &rest[..open]) {
            // `struct Name(Type);`: its own name is the only one there is.
            hits.push((name.clone(), name));
        }
    }
    (hits, seen)
}

/// `(function, argument)` of every credential an `#[instrument]` in `src`
/// records, and how many `#[instrument]` functions were read.
fn scan_spans(src: &str) -> (Vec<(String, String)>, usize) {
    let s = blank_non_code(src);
    let (mut hits, mut seen, mut i) = (Vec::new(), 0, 0);
    while i < s.len() {
        if s[i] != '#' || s.get(i + 1) != Some(&'[') {
            i += 1;
            continue;
        }
        let end = after_close(&s, i + 1);
        let attr = &s[i + 2..end - 1];
        i = end;
        let path = attr.iter().position(|c| *c == '(').unwrap_or(attr.len());
        if words(&attr[..path]).last().map(String::as_str) != Some("instrument") {
            continue;
        }
        let settings = match attr.get(path) {
            Some(_) => split_commas(&attr[path + 1..after_close(attr, path) - 1]),
            None => Vec::new(),
        };
        let mut skipped = settings.iter().map(|p| words(p)).filter_map(|mut w| {
            let skips = matches!(w.first().map(String::as_str), Some("skip" | "skip_all"));
            skips.then(|| w.split_off(1))
        });
        let skip_all = settings.iter().any(|p| words(p) == ["skip_all"]);
        let skipped = skipped.next().unwrap_or_default();

        // `[attributes] [pub] [async] fn name [<generics>] ( arguments )`.
        let rest = skip_attributes(&s[i..]);
        let mut depth = 0;
        let Some(open) = rest.iter().enumerate().position(|(k, c)| {
            match c {
                '<' => depth += 1,
                '>' if rest[k - 1] != '-' => depth -= 1,
                _ => {}
            }
            // Not the parenthesis of `pub(crate)`.
            *c == '(' && depth == 0 && words(&rest[..k]).iter().any(|w| w == "fn")
        }) else {
            continue;
        };
        let head = words(&rest[..open]);
        let Some(f) = head.iter().position(|w| w == "fn") else {
            continue;
        };
        seen += 1;
        if skip_all {
            continue;
        }
        for arg in split_commas(&rest[open + 1..after_close(rest, open) - 1]) {
            let arg = skip_attributes(arg);
            let Some(colon) = arg.iter().position(|c| *c == ':') else {
                continue;
            };
            let name = words(&arg[..colon]).pop().unwrap_or_default();
            let ty = words(&arg[colon + 1..]);
            let credential = named_like_a_secret(&name)
                || ty.iter().any(|w| w.ends_with("ConnectOptions"))
                || SPAN_CREDENTIALS
                    .iter()
                    .any(|(n, t)| *n == name && (t.is_empty() || ty.iter().any(|w| w == t)));
            if credential && !skipped.contains(&name) {
                hits.push((head[f + 1].clone(), name));
            }
        }
    }
    (hits, seen)
}

/// Every field of a `tracing` macro in `src` that shows a ceremony id as it
/// is, how many macros were read, and how many fields use `log_tag`. A bare
/// `id` counts in a file that uses `log_tag`: there it is a ceremony's.
fn scan_log_lines(src: &str) -> (Vec<String>, usize, usize) {
    let s = blank_non_code(src);
    let ceremony_file = words(&s).iter().any(|w| w == "log_tag");
    // The words of a field's name, or of its value.
    let is_id = |w: &[String]| {
        w.last().is_some_and(|w| CEREMONY_IDS.contains(&w.as_str()))
            || (ceremony_file && w == ["id"])
    };
    let (mut hits, mut seen, mut tagged) = (Vec::new(), 0, 0);
    for bang in (0..s.len()).filter(|i| s[*i] == '!') {
        let name = s[..bang]
            .iter()
            .rposition(|c| !(c.is_alphanumeric() || *c == '_'))
            .map_or(0, |i| i + 1);
        let name: String = s[name..bang].iter().collect();
        let Some(open) = (bang + 1..s.len()).find(|i| !s[*i].is_whitespace()) else {
            continue;
        };
        if !TRACING_MACROS.contains(&name.as_str()) || !matches!(s[open], '(' | '[' | '{') {
            continue;
        }
        seen += 1;
        for part in split_commas(&s[open + 1..after_close(&s, open) - 1]) {
            let all = words(part);
            if all.iter().any(|w| w == "log_tag") {
                tagged += 1;
                continue;
            }
            // `name = value`, or a value alone (`%session`), which names itself.
            let (name, value) = match part.iter().position(|c| *c == '=') {
                Some(eq) => (words(&part[..eq]), words(&part[eq + 1..])),
                None => (Vec::new(), all),
            };
            if is_id(&name) || is_id(&value) {
                hits.push(part.iter().collect::<String>().trim().to_string());
            }
        }
    }
    (hits, seen, tagged)
}

/// Every `.rs` file under `dir`, recursively.
fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().and_then(|x| x.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

/// Every `.rs` file of every crate's and service's src, in order.
fn source_files(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for group in ["crates", "services"] {
        let members = std::fs::read_dir(root.join(group))
            .unwrap_or_else(|e| panic!("read {group}/: {e}"))
            .flatten();
        for m in members {
            rust_files(&m.path().join("src"), &mut files);
        }
    }
    files.sort();
    files
}

#[test]
fn no_log_line_shows_a_ceremony_id() {
    let root = Path::new(ROOT);
    let (mut found, mut macros, mut tags) = (Vec::new(), 0, 0);
    for f in source_files(root) {
        let src = std::fs::read_to_string(&f).unwrap_or_else(|e| panic!("{}: {e}", f.display()));
        let (hits, seen, tagged) = scan_log_lines(&src);
        macros += seen;
        tags += tagged;
        let rel = f.strip_prefix(root).unwrap().display();
        found.extend(hits.into_iter().map(|h| format!("{rel}: {h}")));
    }
    // Calibration: the walk and the parser saw the tree.
    assert!(macros > 500, "only {macros} tracing macros were read");
    assert!(tags > 30, "only {tags} tagged ids were read");
    assert!(
        found.is_empty(),
        "{} log field(s) show a ticket, session, act or enrollment id; log \
         `epigraph_crypto::log_tag(id)` instead:\n{}",
        found.len(),
        found.join("\n")
    );
}

#[test]
fn the_log_line_scan_reads_each_shape_of_field() {
    let hits = |src: &str| scan_log_lines(src).0;
    assert_eq!(
        hits(
            r#"tracing::info!(target: "elevation", ticket = %t, x = ?c.session_id, "opened, act");
               warn! { %session, "x" }
               tracing::info_span!("s", act = tracing::field::display(a));
               debug!(anchored_by = ?a.map(|x| x), n = f(1, 2));"#
        ),
        [
            "ticket = %t",
            "x = ?c.session_id",
            "%session",
            "act = tracing::field::display(a)",
            "anchored_by = ?a.map(|x| x)"
        ]
    );
    // A bare `id` counts only where the file handles ceremony ids.
    assert_eq!(hits("info!(id = %id);"), Vec::<String>::new());
    assert_eq!(
        hits("info!(ticket = %log_tag(id), c = %client.id); info!(id = %x); info!(x = %id);"),
        ["id = %x", "x = %id"]
    );
    assert_eq!(
        hits(
            r#"info!(session = %epigraph_crypto::log_tag(session), replaced = session.is_some());
               println!("{}", session); // info!(ticket = %ticket)
               info!("ticket = {n}"); if a != session {}"#
        ),
        Vec::<String>::new()
    );
}

#[test]
fn no_debug_derive_or_span_shows_a_secret() {
    let root = Path::new(ROOT);
    let files = source_files(root);
    let (mut found, mut types, mut spans) = (Vec::new(), 0, 0);
    for f in &files {
        let src = std::fs::read_to_string(f).unwrap_or_else(|e| panic!("{}: {e}", f.display()));
        let rel = f.strip_prefix(root).unwrap().to_string_lossy().into_owned();
        let (hits, seen) = scan(&src);
        types += seen;
        found.extend(hits.into_iter().map(|(t, m)| (rel.clone(), t, m)));
        let (hits, seen) = scan_spans(&src);
        spans += seen;
        found.extend(hits.into_iter().map(|(f, a)| (rel.clone(), f, a)));
    }
    // Calibration: the walk and the parser saw the tree.
    assert!(types > 1000, "only {types} types deriving Debug were read");
    assert!(spans > 400, "only {spans} instrumented functions were read");

    let new: Vec<String> = found
        .iter()
        .filter(|(f, t, m)| {
            !NOT_SECRET
                .iter()
                .any(|(rf, rt, rm, _)| (*rf, *rt, *rm) == (f.as_str(), t.as_str(), m.as_str()))
        })
        .map(|(f, t, m)| format!("{f}: {t}.{m}"))
        .collect();
    assert!(
        new.is_empty(),
        "{} secret field(s) in a type that derives Debug, or argument(s) an #[instrument] \
         records. For a type, drop `Debug` from the derive or write it by hand with \
         \"<redacted>\" for the field; for a function, name the argument in `skip(..)`. What \
         is not a secret goes in NOT_SECRET with the reason:\n{}",
        new.len(),
        new.join("\n")
    );
    for (rf, rt, rm, _) in NOT_SECRET {
        assert!(
            found
                .iter()
                .any(|(f, t, m)| (f.as_str(), t.as_str(), m.as_str()) == (*rf, *rt, *rm)),
            "stale NOT_SECRET entry: {rf}: {rt}.{rm}"
        );
    }
}

#[test]
fn the_scan_reads_each_shape_of_declaration() {
    let hits = |src: &str| -> Vec<String> {
        scan(src)
            .0
            .into_iter()
            .map(|(t, m)| format!("{t}.{m}"))
            .collect()
    };
    // Attributes and docs between the derive and the item; brackets in
    // strings; a field after an attribute and a visibility.
    assert_eq!(
        hits(
            r##"
            #[derive(Parser, Debug)]
            #[command(
                name = "x)]",
                about = r#"a "quoted" ] line"#
            )]
            /// Docs with a { brace.
            pub struct Cli {
                #[arg(long, env = "DATABASE_URL")]
                pub(crate) database_url: String,
                names: std::collections::BTreeMap<String, String>,
                openai_api_key: Option<String>,
            }"##
        ),
        ["Cli.database_url", "Cli.openai_api_key"]
    );
    // Enum variants, tuple and struct shaped, and a tuple struct.
    assert_eq!(
        hits(
            "#[derive(Debug, Clone)] enum A { ApiKey(String), Mint { id: String, \
             client_secret: String }, None }
             #[derive(Debug)] struct RawToken(String);
             #[derive(Debug)] struct K<'a> { sep: [char; 1], base_key: &'a [u8; 32] }"
        ),
        [
            "A.ApiKey",
            "A.client_secret",
            "RawToken.RawToken",
            "K.base_key"
        ]
    );
    // A function-typed field does not hide the ones after it.
    assert_eq!(
        hits(
            "#[derive(Debug)] struct F { f: fn(u8) -> u8, token: String, \
             secret_key: Vec<u8>, encryption_key: [u8; 32] }"
        ),
        ["F.token", "F.secret_key", "F.encryption_key"]
    );
    // Not secrets, or not derived.
    assert_eq!(
        hits(
            "#[derive(Debug)] struct A { token_type: String, public_key: [u8; 32], \
             max_tokens: usize, has_token: bool }
             #[derive(Clone)] struct B { token: String }
             struct C { token: String }
             impl std::fmt::Debug for C {}
             // #[derive(Debug)] struct D { token: String }
             "
        ),
        Vec::<String>::new()
    );
}

#[test]
fn the_span_scan_reads_each_shape_of_function() {
    let hits = |src: &str| -> Vec<String> {
        scan_spans(src)
            .0
            .into_iter()
            .map(|(f, a)| format!("{f}.{a}"))
            .collect()
    };
    assert_eq!(
        hits(
            "#[instrument] pub(crate) async fn a(conn: &mut C, ticket: Uuid) {}
             #[tracing::instrument(skip(conn), fields(n = f(1, 2)))]
             /// Docs.
             #[must_use]
             pub fn b<F: Fn(u8) -> u8, E>(f: F, mut api_key: &str, act: Uuid) -> u8 { 0 }
             #[instrument(level = 1, skip(self))]
             fn c(&self, options: PgConnectOptions, code: &str) {}"
        ),
        ["a.ticket", "b.api_key", "b.act", "c.options", "c.code"]
    );
    // Skipped, not a credential, or not instrumented.
    assert_eq!(
        hits(
            "#[instrument(skip(conn, ticket))] fn a(conn: C, ticket: Uuid) {}
             #[instrument(skip_all, fields(id = 1))] fn b(token: &str) {}
             #[instrument] fn c(act: &str, client: Uuid, options: PoolOptions) {}
             #[must_use] fn d(token: &str) {}"
        ),
        Vec::<String>::new()
    );
}
