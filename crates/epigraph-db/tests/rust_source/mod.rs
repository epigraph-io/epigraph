//! A small reader of Rust source text for this crate's cross-crate ratchets
//! (`shared_test_pool_ratchet.rs`, `write_gate_crates_lint.rs`).
//!
//! It answers three questions about a file without parsing it:
//!
//! * [`Source::code`] and [`Source::strings`]: what is code and what is the
//!   inside of a string literal. Both are byte-for-byte as long as the file,
//!   with everything else blanked, so an offset found in one can be looked up
//!   in the other. Comments are in neither.
//! * [`Source::item_at`]: which `fn` (or `const`/`static`) an offset is in.
//! * [`Source::test_only`]: which `#[cfg(..)]` items are compiled only into
//!   tests. Each is one balanced item, so code BELOW a test module is still
//!   read; `write_gate_lint.rs` and its siblings stop at the first
//!   `#[cfg(test)]` instead, which suits a repo file and not a binary.
//!
//! Where it cannot tell, it errs towards reporting: a `#[cfg(test)]` item whose
//! end it misjudges is read as production code, never the other way round.

#![allow(dead_code)] // each lint uses a different subset of this module

use std::ops::Range;
use std::path::{Path, PathBuf};

/// The byte [`Source::strings`] holds where a literal ends, so that a match
/// cannot run from one literal into the next.
pub const END: u8 = 0;

pub struct Source {
    /// Code, with comments and the insides of literals blanked.
    pub code: Vec<u8>,
    /// The insides of string literals, with all else blanked. `\"` and a
    /// `\`-newline continuation read as spaces, `\n` as a newline.
    pub strings: Vec<u8>,
    items: Vec<(Range<usize>, String)>,
}

impl Source {
    pub fn read(text: &str) -> Self {
        let (code, strings) = views(text.as_bytes());
        let items = items(&code);
        Self {
            code,
            strings,
            items,
        }
    }

    /// The innermost `fn` around `at`, else the `const`/`static` (as
    /// `const NAME`), else `None`.
    pub fn item_at(&self, at: usize) -> Option<&str> {
        self.item_range_at(at).map(|(_, name)| name)
    }

    /// [`Self::item_at`] with the item's extent.
    pub fn item_range_at(&self, at: usize) -> Option<(Range<usize>, &str)> {
        self.items
            .iter()
            .filter(|(r, _)| r.contains(&at))
            .min_by_key(|(r, _)| r.len())
            .map(|(r, name)| (r.clone(), name.as_str()))
    }

    /// Items compiled only into tests: `#[cfg(test)]` and `#[cfg(all(test,
    /// ..))]`. `any(test, ..)` and `not(test)` also build outside a test.
    pub fn test_only(&self) -> Vec<Range<usize>> {
        self.cfg_items(|cond| cond == "test" || cond.starts_with("all(test,"))
    }

    /// Items a test build may compile: [`Self::test_only`] and `any(test, ..)`.
    pub fn test_reachable(&self) -> Vec<Range<usize>> {
        self.cfg_items(|cond| {
            cond == "test" || cond.starts_with("all(test,") || cond.starts_with("any(test,")
        })
    }

    /// The modules a test build alone may compile that live in another file:
    /// the `x` of each `#[cfg(test)] mod x;` (and [`Self::test_reachable`]'s
    /// other forms).
    pub fn test_reachable_files(&self) -> Vec<String> {
        self.test_reachable()
            .into_iter()
            .filter_map(|r| {
                let item = String::from_utf8_lossy(&self.code[r]).into_owned();
                let (_, name) = item.strip_suffix(';')?.rsplit_once("mod ")?;
                let name = name.trim();
                (!name.is_empty() && name.bytes().all(is_ident)).then(|| name.to_string())
            })
            .collect()
    }

    fn cfg_items(&self, want: impl Fn(&str) -> bool) -> Vec<Range<usize>> {
        const ATTR: &[u8] = b"#[cfg(";
        let mut out = Vec::new();
        for at in find_all(&self.code, ATTR) {
            let open = at + ATTR.len() - 1;
            let close = balanced(&self.code, open, b'(', b')');
            let cond: String = self.code[open + 1..close.saturating_sub(1)]
                .iter()
                .map(|b| *b as char)
                .filter(|c| !c.is_whitespace())
                .collect();
            if want(&cond) {
                out.push(at..item_end(&self.code, close));
            }
        }
        out
    }
}

/// 1-based line of `at`.
pub fn line_of(text: &str, at: usize) -> usize {
    text.as_bytes()[..at]
        .iter()
        .filter(|b| **b == b'\n')
        .count()
        + 1
}

pub fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

pub fn find_all(hay: &[u8], needle: &[u8]) -> Vec<usize> {
    hay.windows(needle.len())
        .enumerate()
        .filter_map(|(i, w)| (w == needle).then_some(i))
        .collect()
}

/// Offsets where `word` stands as a whole identifier.
pub fn find_ident(code: &[u8], word: &str) -> Vec<usize> {
    find_all(code, word.as_bytes())
        .into_iter()
        .filter(|&i| {
            let after = i + word.len();
            (i == 0 || !is_ident(code[i - 1])) && (after == code.len() || !is_ident(code[after]))
        })
        .collect()
}

/// The repository root. The climb is here, beside the walk, so that
/// `.github/scripts/test-shard.py` sees a whole-tree scan and attributes it to
/// every test that uses this module (its `WALKERS`).
pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crates/epigraph-db has two ancestors")
        .to_path_buf()
}

/// Every `.rs` under `dir`, sorted. Build output is skipped.
pub fn rs_files(dir: &Path) -> Vec<PathBuf> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                if path.file_name().is_some_and(|n| n != "target") {
                    walk(&path, out);
                }
            } else if path.extension().is_some_and(|x| x == "rs") {
                out.push(path);
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, &mut out);
    out.sort();
    out
}

/// One past the bracket that closes the one at `open`.
fn balanced(code: &[u8], open: usize, up: u8, down: u8) -> usize {
    let mut depth = 0usize;
    for (i, &b) in code.iter().enumerate().skip(open) {
        if b == up {
            depth += 1;
        } else if b == down {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return i + 1;
            }
        }
    }
    code.len()
}

/// One past the item whose attribute ends at `from`: its `;`, its `{ .. }`, or
/// (a field, a match arm, an argument) the `,` or closing bracket before
/// either.
fn item_end(code: &[u8], from: usize) -> usize {
    // `from` is just inside the attribute's own `]`.
    let mut i = from + 1;
    let mut depth = 0usize;
    while i < code.len() {
        match code[i] {
            b'(' | b'[' => depth += 1,
            b')' | b']' if depth > 0 => depth -= 1,
            b')' | b']' | b'}' => return i,
            b'{' if depth == 0 => return balanced(code, i, b'{', b'}'),
            b';' | b',' if depth == 0 => return i + 1,
            _ => {}
        }
        i += 1;
    }
    code.len()
}

fn word_after(code: &[u8], mut i: usize) -> (usize, String) {
    while i < code.len() && code[i].is_ascii_whitespace() {
        i += 1;
    }
    let start = i;
    while i < code.len() && is_ident(code[i]) {
        i += 1;
    }
    (i, String::from_utf8_lossy(&code[start..i]).into_owned())
}

fn items(code: &[u8]) -> Vec<(Range<usize>, String)> {
    let mut out = Vec::new();
    for at in find_ident(code, "fn") {
        let (mut i, name) = word_after(code, at + 2);
        if name.is_empty() {
            continue; // an `fn(..)` type
        }
        let mut depth = 0usize;
        while i < code.len() {
            match code[i] {
                b'(' | b'[' => depth += 1,
                b')' | b']' => depth = depth.saturating_sub(1),
                b';' if depth == 0 => break, // a declaration without a body
                b'{' if depth == 0 => {
                    out.push((at..balanced(code, i, b'{', b'}'), name));
                    break;
                }
                _ => {}
            }
            i += 1;
        }
    }
    for kind in ["const", "static"] {
        for at in find_ident(code, kind) {
            let (i, name) = word_after(code, at + kind.len());
            if name.is_empty() || name == "fn" {
                continue;
            }
            // `const N: T = ..;` and not a `const N: usize` generic parameter,
            // whose `=` or `;` comes after a closing `>`.
            let mut depth = 0usize;
            for (j, &b) in code.iter().enumerate().skip(i) {
                match b {
                    b'(' | b'[' | b'{' => depth += 1,
                    b')' | b']' | b'}' if depth == 0 => break,
                    b')' | b']' | b'}' => depth -= 1,
                    b';' if depth == 0 => {
                        out.push((at..j, format!("const {name}")));
                        break;
                    }
                    _ => {}
                }
            }
        }
    }
    out
}

/// The code view and the strings view of `src` (see [`Source`]).
fn views(src: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let blank = |b: &u8| if *b == b'\n' { b'\n' } else { b' ' };
    let mut code: Vec<u8> = src.iter().map(blank).collect();
    let mut strings = code.clone();
    let mut i = 0;
    while i < src.len() {
        let next = src.get(i + 1).copied();
        match src[i] {
            b'/' if next == Some(b'/') => {
                while i < src.len() && src[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if next == Some(b'*') => {
                let mut depth = 0usize;
                while i < src.len() {
                    if src[i..].starts_with(b"/*") {
                        depth += 1;
                        i += 2;
                    } else if src[i..].starts_with(b"*/") {
                        depth -= 1;
                        i += 2;
                        if depth == 0 {
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            b'"' => {
                code[i] = b'"';
                i += 1;
                while i < src.len() && src[i] != b'"' {
                    if src[i] == b'\\' {
                        if let Some(&escaped) = src.get(i + 1) {
                            strings[i + 1] = if escaped == b'n' { b'\n' } else { b' ' };
                        }
                        i += 2;
                    } else {
                        strings[i] = src[i];
                        i += 1;
                    }
                }
                if i < src.len() {
                    code[i] = b'"';
                    strings[i] = END;
                }
                i += 1;
            }
            // `r"..."`, `r#"..."#`, and either after a `b` or a `c`.
            b'r' if raw_hashes(src, i).is_some() => {
                let hashes = raw_hashes(src, i).unwrap_or(0);
                let open = i + 1 + hashes;
                code[i..=open].copy_from_slice(&src[i..=open]);
                let mut close = vec![b'"'];
                close.resize(1 + hashes, b'#');
                i = open + 1;
                while i < src.len() && !src[i..].starts_with(&close) {
                    strings[i] = src[i];
                    i += 1;
                }
                if i < src.len() {
                    code[i] = b'"';
                    strings[i] = END;
                }
                i += close.len();
            }
            b'\'' => {
                // A char literal, or a lifetime's tick.
                let close = if next == Some(b'\\') {
                    (i + 3..(i + 14).min(src.len())).find(|&k| src[k] == b'\'')
                } else {
                    (i + 2..(i + 6).min(src.len()))
                        .find(|&k| src[k] == b'\'')
                        .filter(|&k| k == i + 2 || !src[i + 1].is_ascii())
                };
                i = close.unwrap_or(i) + 1;
            }
            b => {
                code[i] = b;
                i += 1;
            }
        }
    }
    (code, strings)
}

/// How many `#` the raw string opening at `i` has, if one opens there.
fn raw_hashes(src: &[u8], i: usize) -> Option<usize> {
    let prefixed = i > 0 && matches!(src[i - 1], b'b' | b'c');
    let before = if prefixed {
        i.checked_sub(2)
    } else {
        i.checked_sub(1)
    };
    if before.is_some_and(|k| is_ident(src[k])) {
        return None;
    }
    let hashes = src[i + 1..].iter().take_while(|b| **b == b'#').count();
    (src.get(i + 1 + hashes) == Some(&b'"')).then_some(hashes)
}
