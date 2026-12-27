//! Where `epigraph-group` takes its secret keys from: a file, standard input,
//! or (deprecated, with a warning) the argument itself. Run as the real binary,
//! because the warning and standard input belong to the process.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use ed25519_dalek::SigningKey;
use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-group");
const GROUP: &str = "00000000-0000-0000-0000-0000000000a1";
const MEMBER: &str = "00000000-0000-0000-0000-0000000000b2";

/// A scratch directory, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let dir =
            std::env::temp_dir().join(format!("group-secret-inputs-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).expect("scratch dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Out {
    ok: bool,
    stdout: String,
    stderr: String,
}

impl Out {
    fn json(&self) -> Value {
        assert!(self.ok, "stderr: {}", self.stderr);
        serde_json::from_str(&self.stdout).expect("JSON on stdout")
    }
}

fn run(args: &[&str], stdin: &str) -> Out {
    let mut child = Command::new(BIN)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn epigraph-group");
    // A run that never reads its input closes the pipe first; that is not a
    // failure of the run.
    let _ = child
        .stdin
        .take()
        .expect("piped")
        .write_all(stdin.as_bytes());
    let out = child.wait_with_output().expect("wait");
    Out {
        ok: out.status.success(),
        stdout: String::from_utf8(out.stdout).expect("UTF-8"),
        stderr: String::from_utf8(out.stderr).expect("UTF-8"),
    }
}

/// `hex` in a file of its own that only its owner may read, with the trailing
/// newline an editor leaves.
fn key_file(dir: &Path, name: &str, hex: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, format!("{hex}\n")).expect("write key file");
    #[cfg(unix)]
    set_mode(&path, 0o600);
    path
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
}

fn public_of(secret: [u8; 32]) -> String {
    hex::encode(SigningKey::from_bytes(&secret).verifying_key().to_bytes())
}

#[test]
fn the_file_stdin_and_argument_forms_agree_and_only_the_argument_warns() {
    let dir = Scratch::new();
    let key = hex::encode([7u8; 32]);
    let file = key_file(dir.path(), "base", &key);
    let file = file.to_str().expect("UTF-8 path");

    let by_file = run(&["epoch-key", "--epoch", "3", "--base-key-file", file], "");
    let by_stdin = run(
        &["epoch-key", "--epoch", "3", "--base-key-file", "-"],
        &format!("{key}\n"),
    );
    let by_arg = run(&["epoch-key", "--epoch", "3", "--base-key", &key], "");

    let epoch_key = by_arg.json()["epoch_key"].clone();
    assert!(epoch_key.as_str().is_some_and(|k| k.len() == 64));
    assert_eq!(by_file.json()["epoch_key"], epoch_key);
    assert_eq!(by_stdin.json()["epoch_key"], epoch_key);

    assert_eq!(by_file.stderr, "");
    assert_eq!(by_stdin.stderr, "");
    assert!(
        by_arg.stderr.contains("warning: --base-key ")
            && by_arg.stderr.contains("--base-key-file")
            && !by_arg.stderr.contains(&key),
        "{}",
        by_arg.stderr
    );
}

/// wrap, unwrap and rewrap with every secret from a file or standard input: the
/// base key that was wrapped comes back out, for the member and then for the
/// recipient the share is re-wrapped for.
#[test]
fn a_ceremony_needs_no_secret_argument() {
    let dir = Scratch::new();
    let (admin, member, recipient) = ([1u8; 32], [2u8; 32], [3u8; 32]);
    let base = hex::encode([9u8; 32]);
    let path = |name: &str, hex: &str| {
        key_file(dir.path(), name, hex)
            .to_str()
            .expect("UTF-8 path")
            .to_string()
    };
    let admin_file = path("admin", &hex::encode(admin));
    let member_file = path("member", &hex::encode(member));
    let recipient_file = path("recipient", &hex::encode(recipient));

    let wrap = |base_from: &str, admin_from: &str, stdin: &str| {
        run(
            &[
                "wrap",
                "--base-key-file",
                base_from,
                "--admin-secret-file",
                admin_from,
                "--member-public",
                &public_of(member),
                "--group-id",
                GROUP,
                "--epoch",
                "0",
                "--member-agent-id",
                MEMBER,
            ],
            stdin,
        )
    };
    let share_of = |out: &Out| {
        out.json()["add_member_request"]["wrapped_key_share"]
            .as_str()
            .expect("a share")
            .to_string()
    };
    let unwrap = |share: &str, secret_file: &str, wrapped_by: [u8; 32], member_id: &str| {
        run(
            &[
                "unwrap",
                "--wrapped-key-share",
                share,
                "--member-secret-file",
                secret_file,
                "--admin-public",
                &public_of(wrapped_by),
                "--group-id",
                GROUP,
                "--epoch",
                "0",
                "--member-agent-id",
                member_id,
            ],
            "",
        )
        .json()["base_key"]
            .clone()
    };

    let wrapped = wrap("-", &admin_file, &base);
    assert_eq!(wrapped.stderr, "");
    let share = share_of(&wrapped);
    assert_eq!(unwrap(&share, &member_file, admin, MEMBER), base.as_str());

    let rewrapped = run(
        &[
            "rewrap",
            "--wrapped-key-share",
            &share,
            "--holder-secret-file",
            &member_file,
            "--wrapped-by",
            &public_of(admin),
            "--from-group-id",
            GROUP,
            "--from-epoch",
            "0",
            "--from-member-agent-id",
            MEMBER,
            "--recipient-public",
            &public_of(recipient),
            "--to-group-id",
            GROUP,
            "--to-epoch",
            "0",
            "--to-member-agent-id",
            GROUP,
        ],
        "",
    );
    assert_eq!(rewrapped.stderr, "");
    assert_eq!(
        unwrap(&share_of(&rewrapped), &recipient_file, member, GROUP),
        base.as_str()
    );

    // One standard input holds one key.
    let both = wrap("-", "-", &base);
    assert!(!both.ok);
    assert!(
        both.stderr.contains("cannot both read standard input"),
        "{}",
        both.stderr
    );
}

#[test]
fn a_secret_is_given_exactly_once_and_a_bad_file_is_named_without_its_content() {
    let dir = Scratch::new();
    let key = hex::encode([7u8; 32]);
    let file = key_file(dir.path(), "base", &key);
    let file = file.to_str().expect("UTF-8 path");
    let epoch_key = |extra: &[&str]| {
        let mut args = vec!["epoch-key", "--epoch", "0"];
        args.extend_from_slice(extra);
        run(&args, "")
    };

    assert!(!epoch_key(&["--base-key", &key, "--base-key-file", file]).ok);
    // With neither, the error asks for the file option, not the deprecated one.
    // A usage error names its flags and repeats nothing typed (`quiet_args`), so
    // the file option is the one flag it names.
    let neither = epoch_key(&[]);
    assert!(
        !neither.ok && neither.stderr.contains("(--base-key-file)"),
        "{}",
        neither.stderr
    );

    let absent = dir.path().join("absent");
    let absent = absent.to_str().expect("UTF-8 path");
    let out = epoch_key(&["--base-key-file", absent]);
    assert!(!out.ok && out.stderr.contains(absent), "{}", out.stderr);

    let short = key_file(dir.path(), "short", &key[..62]);
    let out = epoch_key(&["--base-key-file", short.to_str().expect("UTF-8 path")]);
    assert!(
        !out.ok && out.stderr.contains("must be 32 bytes") && !out.stderr.contains(&key[..62]),
        "{}",
        out.stderr
    );
}

/// A key given where the path of its file belongs is refused without being
/// echoed, for every option that takes a key file and in every spelling.
#[test]
fn a_key_given_as_the_file_name_is_not_echoed() {
    let key = hex::encode([0xabu8; 32]);
    let by_byte = ["ab"; 32];
    let public = public_of([1; 32]);
    let binding = [
        "--group-id",
        GROUP,
        "--epoch",
        "0",
        "--member-agent-id",
        MEMBER,
    ];
    let share = "00".repeat(60);
    let wrap = ["wrap", "--member-public", &public];
    let unwrap = [
        "unwrap",
        "--wrapped-key-share",
        &share,
        "--admin-public",
        &public,
    ];
    let rewrap = [
        "rewrap",
        "--wrapped-key-share",
        &share,
        "--wrapped-by",
        &public,
        "--recipient-public",
        &public,
        "--from-group-id",
        GROUP,
        "--from-epoch",
        "0",
        "--from-member-agent-id",
        MEMBER,
        "--to-group-id",
        GROUP,
        "--to-epoch",
        "0",
        "--to-member-agent-id",
        MEMBER,
    ];
    let options: [(&str, Vec<&str>); 5] = [
        ("--base-key-file", vec!["epoch-key", "--epoch", "0"]),
        (
            "--base-key-file",
            [&wrap[..], &binding, &["--admin-secret-file", "-"]].concat(),
        ),
        (
            "--admin-secret-file",
            [&wrap[..], &binding, &["--base-key-file", "-"]].concat(),
        ),
        ("--member-secret-file", [&unwrap[..], &binding].concat()),
        ("--holder-secret-file", rewrap.to_vec()),
    ];
    for (option, args) in &options {
        for given in [
            key.clone(),
            key.to_uppercase(),
            format!("0x{key}"),
            format!("0X{}", key.to_uppercase()),
            format!(" {key}\n"),
            format!("3={key}"),
            format!("./{key}"),
            key[..62].to_string(),
            by_byte.join(":"),
            by_byte.join(" "),
        ] {
            let mut args = args.clone();
            args.extend([option, given.as_str()]);
            let out = run(&args, &key);
            assert!(!out.ok, "{option} {given:?} must be refused");
            assert!(
                out.stderr.contains(&format!("reading {option} "))
                    && out.stderr.contains("looks like a key"),
                "{option}: {}",
                out.stderr
            );
            let said = format!("{}{}", out.stdout, out.stderr)
                .to_lowercase()
                .replace([':', ' '], "");
            assert!(!said.contains("abababab"), "{option} {given:?}: {said}");
        }
    }
}

/// A key file the group or every local user may read still works, with a
/// warning that names the file and not the key.
#[cfg(unix)]
#[test]
fn a_key_file_others_can_read_is_warned_about_and_still_read() {
    let dir = Scratch::new();
    let key = hex::encode([7u8; 32]);
    let file = key_file(dir.path(), "base", &key);
    let path = file.to_str().expect("UTF-8 path");
    for (mode, warned) in [(0o600, false), (0o400, false), (0o640, true), (0o604, true)] {
        set_mode(&file, mode);
        let out = run(&["epoch-key", "--epoch", "3", "--base-key-file", path], "");
        assert!(out.ok, "mode {mode:o}: {}", out.stderr);
        if warned {
            assert!(
                out.stderr.contains("warning: the --base-key-file")
                    && out.stderr.contains(path)
                    && !out.stderr.contains(&key),
                "mode {mode:o}: {}",
                out.stderr
            );
        } else {
            assert_eq!(out.stderr, "", "mode {mode:o}");
        }
    }

    // A file whose name looks like a key is warned about without its name.
    let name = hex::encode([0xcdu8; 32]);
    let file = key_file(dir.path(), &name, &key);
    set_mode(&file, 0o644);
    let path = file.to_str().expect("UTF-8 path");
    let out = run(&["epoch-key", "--epoch", "3", "--base-key-file", path], "");
    assert!(
        out.ok
            && out.stderr.contains("warning: the --base-key-file")
            && !out.stderr.contains(&name),
        "{}",
        out.stderr
    );
}
