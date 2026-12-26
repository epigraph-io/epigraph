//! Source ratchet: every event type the server writes is classified, and the
//! reserved list is exactly what the code writes.
//!
//! `EventRepository::RESERVED_EVENT_TYPES` names the types a caller may not
//! publish, because a reader takes a record of one as the server's own account
//! of a write. A list kept by hand falls behind the code, so this scan reads
//! the type every production write names, over `crates/*/src/**.rs`:
//!
//! * a call of an `EventRepository` writer ([`WRITERS`]) or of a function that
//!   passes its type on to one ([`WRAPPERS`]) names a string literal or a
//!   constant in [`CONSTANTS`]; that type is reserved, or in
//!   [`CALLER_PUBLISHABLE`] with the reason a caller may publish it too;
//! * a call whose type is any other expression is in [`DYNAMIC`]: a wrapper, or
//!   a caller-typed publish surface, which must ask
//!   `EventRepository::reserved_type_refusal` first;
//! * a statement that inserts into `events` is in `repos/event.rs`, and no
//!   migration writes one;
//! * every reserved type still has a writer.
//!
//! # Limits
//!
//! It reads text. A writer reached through a function pointer, or a table name
//! assembled at run time, is not seen. `#[cfg(test)]` items are left out. It
//! covers this workspace's own source and migrations.

mod lint_text;

use epigraph_db::EventRepository;
use lint_text::spend_views;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The `EventRepository` functions that write a row. The type is the second
/// argument of each.
const WRITERS: &[&str] = &[
    "insert",
    "insert_on",
    "publish_or_log",
    "publish_or_log_conn",
];

/// Functions that pass their second argument on as the type: (file, name).
const WRAPPERS: &[(&str, &str)] = &[("crates/epigraph-api/src/routes/belief.rs", "record_event")];

/// The constants a writer may name its type by (matched on the last segment).
const CONSTANTS: &[(&str, &str)] = &[
    (
        "ASSESSMENT_EVENT_TYPE",
        EventRepository::ASSESSMENT_EVENT_TYPE,
    ),
    (
        "BELIEF_UPDATED_EVENT_TYPE",
        EventRepository::BELIEF_UPDATED_EVENT_TYPE,
    ),
];

/// Types the server writes that a caller may publish as well, each with the
/// reason no reader takes such a record as the server's. None today.
const CALLER_PUBLISHABLE: &[(&str, &str)] = &[];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dynamic {
    /// Passes the type its own caller gave it; its call sites are scanned.
    Wrapper,
    /// The type is the API or MCP caller's: refuses a reserved one first.
    Surface,
}

/// Every write whose type is not a literal or a constant:
/// (file, enclosing function, type expression, what it is).
const DYNAMIC: &[(&str, &str, &str, Dynamic)] = &[
    (
        "crates/epigraph-api/src/routes/belief.rs",
        "record_event",
        "event_type",
        Dynamic::Wrapper,
    ),
    (
        "crates/epigraph-api/src/routes/events.rs",
        "create_event",
        "&event_type",
        Dynamic::Surface,
    ),
    (
        "crates/epigraph-db/src/repos/event.rs",
        "insert",
        "event_type",
        Dynamic::Wrapper,
    ),
    (
        "crates/epigraph-db/src/repos/event.rs",
        "publish_or_log",
        "event_type",
        Dynamic::Wrapper,
    ),
    (
        "crates/epigraph-mcp/src/tools/events.rs",
        "publish_event",
        "&params.event_type",
        Dynamic::Surface,
    ),
];

const EVENT_REPO: &str = "crates/epigraph-db/src/repos/event.rs";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crates/epigraph-db has two parents")
        .to_path_buf()
}

fn collect(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect(&path, ext, out);
        } else if path.extension().is_some_and(|e| e == ext) {
            out.push(path);
        }
    }
}

/// Production source, `(path from the repo root, text)`: comments and test
/// items removed, string contents kept.
fn sources() -> Vec<(String, String)> {
    let root = repo_root();
    let mut files = Vec::new();
    for krate in std::fs::read_dir(root.join("crates"))
        .expect("crates/")
        .flatten()
    {
        collect(&krate.path().join("src"), "rs", &mut files);
    }
    let mut out: Vec<(String, String)> = files
        .into_iter()
        .map(|p| {
            let rel = p
                .strip_prefix(&root)
                .expect("under the root")
                .to_string_lossy()
                .replace('\\', "/");
            let src = std::fs::read_to_string(&p).expect("readable source");
            (rel, production(&src))
        })
        .collect();
    out.sort();
    out
}

fn production(src: &str) -> String {
    without_test_items(&spend_views(src).1)
}

/// `src` without its `#[cfg(test)]` items. rustfmt closes an item at the
/// indent it opened at; one that never closes panics rather than hiding what
/// follows it.
fn without_test_items(src: &str) -> String {
    let indent = |l: &str| l.len() - l.trim_start().len();
    let mut out = String::with_capacity(src.len());
    let mut lines = src.lines();
    while let Some(line) = lines.next() {
        if line.trim() != "#[cfg(test)]" {
            out.push_str(line);
            out.push('\n');
            continue;
        }
        let at = indent(line);
        let mut head = lines.next().expect("an item follows its attribute");
        while head.trim_start().starts_with("#[") || head.trim().is_empty() {
            head = lines.next().expect("an item follows its attributes");
        }
        let one_line = head.trim_end().ends_with(';')
            || (head.contains('{') && head.matches('{').count() == head.matches('}').count());
        if !one_line {
            loop {
                let l = lines
                    .next()
                    .unwrap_or_else(|| panic!("the test item `{}` never closes", head.trim()));
                if indent(l) == at && l.trim_start().starts_with(['}', ']', ')']) {
                    break;
                }
            }
        }
    }
    out
}

fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// The arguments of the call whose `(` is at `open`.
fn arguments(src: &str, open: usize) -> Vec<String> {
    let b = src.as_bytes();
    let (mut depth, mut in_str, mut from, mut i) = (0i32, false, open + 1, open);
    let mut out = Vec::new();
    while i < b.len() {
        match b[i] {
            b'\\' if in_str => i += 1,
            b'"' => in_str = !in_str,
            _ if in_str => {}
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    out.push(src[from..i].trim().to_string());
                    return out;
                }
            }
            b',' if depth == 1 => {
                out.push(src[from..i].trim().to_string());
                from = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    panic!(
        "a call never closes: {}",
        src[open..].chars().take(80).collect::<String>()
    );
}

/// The name of the last `fn` declared before `at`.
fn enclosing_fn(src: &str, at: usize) -> String {
    let start = src[..at].rfind("fn ").expect("a call is in a function") + 3;
    src[start..]
        .bytes()
        .take_while(|b| is_ident(*b))
        .map(char::from)
        .collect()
}

/// One event write: the offset of the call and the type it names, as written.
struct Site {
    file: String,
    at: usize,
    function: String,
    type_arg: String,
}

/// The offset of the `(` that calls the name ending at `end`, past any
/// turbofish; `None` when it is not called there.
fn call_open(src: &str, end: usize) -> Option<usize> {
    let rest = &src[end..];
    let Some(generics) = rest.strip_prefix("::<") else {
        return rest.starts_with('(').then_some(end);
    };
    let (mut depth, mut before) = (1i32, ' ');
    for (i, c) in generics.char_indices() {
        match c {
            '<' => depth += 1,
            '>' if before != '-' => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            let open = end + "::<".len() + i + 1;
            return src[open..].starts_with('(').then_some(open);
        }
        before = c;
    }
    None
}

fn sites(file: &str, src: &str) -> Vec<Site> {
    let mut opens = BTreeSet::new();
    let mut calls = |name: &str| {
        for (at, _) in src.match_indices(name) {
            let before = src[..at].bytes().next_back();
            if src[..at].ends_with("fn ") || before.is_some_and(is_ident) {
                continue;
            }
            if let Some(open) = call_open(src, at + name.len()) {
                opens.insert((at, open));
            }
        }
    };
    for w in WRITERS {
        // `SecurityEventRepository::insert(` is another table's.
        calls(&format!("EventRepository::{w}"));
        if file == EVENT_REPO {
            calls(&format!("Self::{w}"));
        }
    }
    for (_, name) in WRAPPERS.iter().filter(|(f, _)| *f == file) {
        calls(name);
    }
    opens
        .into_iter()
        .map(|(at, open)| {
            let args = arguments(src, open);
            Site {
                file: file.to_string(),
                at,
                function: enclosing_fn(src, at),
                type_arg: args.get(1).cloned().unwrap_or_default(),
            }
        })
        .collect()
}

/// The type a write names, when it is a literal or a known constant.
fn named_type(type_arg: &str) -> Option<String> {
    if let Some(lit) = type_arg
        .strip_prefix('"')
        .and_then(|t| t.strip_suffix('"'))
        .filter(|t| !t.contains('"'))
    {
        return Some(lit.to_string());
    }
    let last = type_arg.rsplit("::").next().unwrap_or(type_arg);
    CONSTANTS
        .iter()
        .find(|(name, _)| *name == last)
        .map(|(_, value)| (*value).to_string())
}

/// Whether `src` gives `EventRepository` a name [`sites`] does not look for:
/// `EventRepository as E`, `type E = EventRepository;` or a call through
/// `<EventRepository>::`.
fn renames_the_repository(src: &str) -> bool {
    const NAME: &str = "EventRepository";
    src.match_indices(NAME).any(|(at, _)| {
        if src[..at].bytes().next_back().is_some_and(is_ident) {
            return false;
        }
        let after = &src[at + NAME.len()..];
        let statement = src[..at].rfind([';', '{', '}']).map_or(0, |i| i + 1);
        after.starts_with(" as ")
            || after.starts_with(">::")
            || (after.starts_with(';')
                && src[statement..at].split_whitespace().any(|w| w == "type"))
    })
}

/// How often `text` inserts into the `events` table, in any case, spacing and
/// quoting.
fn event_inserts(text: &str) -> usize {
    let spaced = text
        .replace("\\\n", " ")
        .replace("\\\"", " ")
        .replace('"', " ")
        .to_ascii_lowercase()
        .replace('(', " ( ");
    let flat = spaced
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace(" .", ".")
        .replace(". ", ".");
    let words: Vec<&str> = flat.split_whitespace().collect();
    words
        .windows(3)
        .filter(|w| {
            w[0] == "insert" && w[1] == "into" && matches!(w[2], "events" | "public.events")
        })
        .count()
}

fn all_sites() -> Vec<Site> {
    sources()
        .iter()
        .flat_map(|(file, src)| sites(file, src))
        .collect()
}

#[test]
fn every_event_type_the_server_writes_is_classified() {
    let mut problems = Vec::new();
    for s in all_sites() {
        let place = format!("{}::{}", s.file, s.function);
        match named_type(&s.type_arg) {
            Some(t) => {
                let reserved = EventRepository::is_reserved_type(&t);
                let publishable = CALLER_PUBLISHABLE.iter().any(|(p, _)| *p == t);
                if reserved == publishable {
                    problems.push(format!(
                        "{place} writes {t:?}, which is {}: add it to \
                         EventRepository::RESERVED_EVENT_TYPES, or to CALLER_PUBLISHABLE here \
                         with the reason a caller may publish it too",
                        if reserved {
                            "in both lists"
                        } else {
                            "in neither list"
                        }
                    ));
                }
            }
            None => {
                if !DYNAMIC
                    .iter()
                    .any(|(f, n, a, _)| *f == s.file && *n == s.function && *a == s.type_arg)
                {
                    problems.push(format!(
                        "{place} writes an event of type `{}`, which this scan cannot name: use \
                         a literal, a constant in CONSTANTS, or register it in DYNAMIC",
                        s.type_arg
                    ));
                }
            }
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn every_reserved_type_has_a_writer() {
    let written: BTreeSet<String> = all_sites()
        .iter()
        .filter_map(|s| named_type(&s.type_arg))
        .collect();
    let mut seen = BTreeSet::new();
    for t in EventRepository::RESERVED_EVENT_TYPES {
        assert!(seen.insert(*t), "{t} is listed twice");
        assert!(
            written.contains(*t),
            "{t} is reserved but nothing writes it"
        );
    }
    for (t, why) in CALLER_PUBLISHABLE {
        assert!(written.contains(*t), "{t} is listed but nothing writes it");
        assert!(!why.trim().is_empty(), "{t} needs its reason");
    }
}

#[test]
fn every_caller_typed_surface_asks_for_the_refusal_first() {
    let files = sources();
    let all = all_sites();
    for (file, function, arg, kind) in DYNAMIC {
        let here: Vec<&Site> = all
            .iter()
            .filter(|s| s.file == *file && s.function == *function && s.type_arg == *arg)
            .collect();
        assert!(!here.is_empty(), "stale DYNAMIC entry {file}::{function}");
        if *kind == Dynamic::Surface {
            let src = &files.iter().find(|(f, _)| f == file).expect("scanned").1;
            for s in here {
                let start = src[..s.at].rfind("fn ").expect("its own function");
                assert!(
                    src[start..s.at].contains("EventRepository::reserved_type_refusal("),
                    "{file}::{function} publishes a caller's type without asking \
                     EventRepository::reserved_type_refusal"
                );
            }
        }
    }
}

#[test]
fn only_the_event_repository_inserts_into_events() {
    for (file, src) in sources() {
        let want = if file == EVENT_REPO { 2 } else { 0 };
        assert_eq!(
            event_inserts(&src),
            want,
            "{file}: write events through EventRepository, so their type is classified"
        );
        assert!(
            !renames_the_repository(&src),
            "{file} renames EventRepository, which this scan cannot follow"
        );
    }
    let mut migrations = Vec::new();
    collect(&repo_root().join("migrations"), "sql", &mut migrations);
    assert!(migrations.len() > 100, "the migrations are read");
    for m in migrations {
        let sql: String = std::fs::read_to_string(&m)
            .expect("readable migration")
            .lines()
            .map(|l| l.split("--").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            event_inserts(&sql),
            0,
            "{} writes an event: classify its type and register it here",
            m.display()
        );
    }
}

/// The scanner on synthetic source, so one that matched nothing could not keep
/// the tests above green.
#[test]
fn the_scanner_reads_calls_and_skips_prose_and_tests() {
    let src = r#"
// EventRepository::insert(pool, "in.comment", None, &p)
async fn writes(tx: &mut T) {
    let _ = crate::repos::EventRepository::publish_or_log_conn(
        &mut *tx,
        "zz.first", // why, and
        Some(f(a, b)),
        &json!({ "k": [1, 2] }),
    )
    .await;
    EventRepository::insert(&pool, kind(a, b), None, &p).await;
    epigraph_db::EventRepository::insert_on(tx, x::ASSESSMENT_EVENT_TYPE, None, &p).await;
    EventRepository::insert_on::<&mut Conn<'_, fn() -> T>>(tx, "zz.turbofish", None, &p).await;
    SecurityEventRepository::insert(&pool, "zz.other_table").await;
    tracing::info!("call EventRepository::insert_on later");
}
#[cfg(test)]
mod tests {
    fn t() {
        EventRepository::insert(&pool, "zz.test_only", None, &p);
    }
}
async fn after() {
    EventRepository::insert(&pool, "zz.after", None, &p).await;
}
"#;
    let found: Vec<(String, String)> = sites("x.rs", &production(src))
        .into_iter()
        .map(|s| (s.function, s.type_arg))
        .collect();
    let want = [
        ("writes", "\"zz.first\""),
        ("writes", "kind(a, b)"),
        ("writes", "x::ASSESSMENT_EVENT_TYPE"),
        ("writes", "\"zz.turbofish\""),
        ("after", "\"zz.after\""),
    ]
    .map(|(f, a)| (f.to_string(), a.to_string()));
    assert_eq!(found, want);
    assert_eq!(named_type("\"zz.first\"").as_deref(), Some("zz.first"));
    assert_eq!(
        named_type("x::ASSESSMENT_EVENT_TYPE").as_deref(),
        Some("claim.assessed")
    );
    assert_eq!(named_type("kind(a, b)"), None);

    assert_eq!(event_inserts("INSERT INTO events (id) VALUES ($1)"), 1);
    assert_eq!(event_inserts("insert  into\n public.events(id)"), 1);
    for quoted in [
        r#"INSERT INTO "public"."events" (id)"#,
        r#"INSERT INTO public . "events"(id)"#,
        r#"INSERT INTO "events" (id)"#,
        r#"query("INSERT INTO \"public\".\"events\" (id)")"#,
    ] {
        assert_eq!(event_inserts(quoted), 1, "{quoted}");
    }
    assert_eq!(event_inserts("INSERT INTO security_events (id)"), 0);
    assert_eq!(event_inserts(r#"INSERT INTO "other"."events" (id)"#), 0);

    for renamed in [
        "use epigraph_db::EventRepository as E;",
        "type E = EventRepository;",
        "pub type E =\n    epigraph_db::EventRepository;",
        "<EventRepository>::insert(&pool, t, None, &p)",
    ] {
        assert!(renames_the_repository(renamed), "{renamed}");
    }
    for plain in [
        "use epigraph_db::EventRepository;",
        "type E = SecurityEventRepository;",
        "type T = u8;\nuse epigraph_db::EventRepository;",
    ] {
        assert!(!renames_the_repository(plain), "{plain}");
    }
}
