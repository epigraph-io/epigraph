//! Where the client-side key tools take a secret key from.
//!
//! A key comes from a file or from standard input. A process's arguments are
//! readable by other local users, so an option that carries the key itself is
//! deprecated: it still works and warns. No message here carries a key.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

/// `-` as a key's file names standard input.
#[must_use]
pub fn is_stdin(path: &Path) -> bool {
    path == Path::new("-")
}

/// How a message names a key file. A key given there by mistake is not echoed:
/// a run of 32 or more hex digits, ignoring spaces and colons, is taken for one.
#[must_use]
pub fn shown_path(path: &Path) -> String {
    let text = path.to_string_lossy();
    let mut run = 0;
    for c in text.chars().filter(|c| !c.is_whitespace() && *c != ':') {
        run = if c.is_ascii_hexdigit() { run + 1 } else { 0 };
        if run >= 32 {
            return "(not shown: its name looks like a key)".to_string();
        }
    }
    text.into_owned()
}

/// Warn that `option` carried a key on the command line. `instead` is what to
/// use, e.g. `--base-key-file <PATH>`.
pub fn warn_key_argument(program: &str, option: &str, instead: &str) {
    eprintln!(
        "{program}: warning: {option} is deprecated and will be removed: it puts a secret key in \
         the process list, where other local users can read it. Use {instead}."
    );
}

/// The text of the key file `path` that `option` names, or of standard input
/// when `path` is `-`. A file its group or every local user may read is used,
/// with a warning.
///
/// # Errors
/// The file or standard input could not be read as text. The error does not
/// name the path; [`shown_path`] does so safely.
pub fn read_key_file(program: &str, option: &str, path: &Path) -> io::Result<String> {
    let mut text = String::new();
    if is_stdin(path) {
        io::stdin().read_to_string(&mut text)?;
    } else {
        let mut file = File::open(path)?;
        file.read_to_string(&mut text)?;
        warn_if_others_can_read(program, option, path, &file);
    }
    Ok(text)
}

#[cfg(unix)]
fn warn_if_others_can_read(program: &str, option: &str, path: &Path, file: &File) {
    use std::os::unix::fs::PermissionsExt;
    let mode = file.metadata().map_or(0, |m| m.permissions().mode());
    if mode & 0o044 != 0 {
        eprintln!(
            "{program}: warning: the {option} {} can be read by other local users (mode {:03o}). \
             Restrict it with chmod 600.",
            shown_path(path),
            mode & 0o777
        );
    }
}

#[cfg(not(unix))]
fn warn_if_others_can_read(_program: &str, _option: &str, _path: &Path, _file: &File) {}
