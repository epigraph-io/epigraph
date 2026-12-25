//! Where `epigraph-privatize` takes a group base key from: a file, standard
//! input, its variable, or (deprecated, with a warning) the argument itself. The
//! real binary against a server that holds an empty plan. `--first-use` names
//! the key's fingerprint, so a run succeeds only with the key it was given.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use epigraph_crypto::base_key_fingerprint;
use wiremock::matchers::{method, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

const PLAN: &str = "00000000-0000-0000-0000-000000000001";
const KEY: [u8; 32] = [0xab; 32];
const EPOCH: u32 = 3;

async fn empty_plan() -> MockServer {
    let server = MockServer::start().await;
    for (manifest, body) in [
        (
            "/unseal-manifest$",
            serde_json::json!({"active_epoch": EPOCH, "left_open": [], "items": []}),
        ),
        (
            "/seal-manifest$",
            serde_json::json!({"epoch": EPOCH, "pad_to": 256, "manifest_digest": "", "items": []}),
        ),
    ] {
        Mock::given(method("GET"))
            .and(path_regex(manifest))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;
    }
    server
}

struct Run {
    ok: bool,
    stdout: String,
    stderr: String,
}

/// `args` after `--plan`, with `stdin` and the base key variable.
fn run(server: &MockServer, verb: &str, args: &[&str], stdin: &str, variable: Option<&str>) -> Run {
    let mut command = Command::new(env!("CARGO_BIN_EXE_epigraph-privatize"));
    command
        .args([verb, "--plan", PLAN])
        .args(args)
        .env_clear()
        .env("EPIGRAPH_API", server.uri())
        .env("EPIGRAPH_TOKEN", "t")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(value) = variable {
        command.env("EPIGRAPH_GROUP_BASE_KEY", value);
    }
    let mut child = command.spawn().expect("spawn");
    // A run that never reads its input closes the pipe first.
    let _ = child
        .stdin
        .take()
        .expect("piped")
        .write_all(stdin.as_bytes());
    let out = child.wait_with_output().expect("wait");
    let run = Run {
        ok: out.status.success(),
        stdout: String::from_utf8(out.stdout).expect("UTF-8"),
        stderr: String::from_utf8(out.stderr).expect("UTF-8"),
    };
    for said in [&run.stdout, &run.stderr] {
        assert!(!said.to_lowercase().contains("abab"), "a key was printed");
    }
    run
}

/// A key file only its owner may read, removed when dropped. It ends in the
/// newline an editor leaves, as `epigraph-group`'s key files may.
struct KeyFile(PathBuf);

impl KeyFile {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("{name}-{}", uuid::Uuid::new_v4()));
        std::fs::write(&path, format!("{}\n", hex::encode(KEY))).expect("write key file");
        let file = Self(path);
        #[cfg(unix)]
        file.set_mode(0o600);
        file
    }

    #[cfg(unix)]
    fn set_mode(&self, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(mode)).expect("chmod");
    }

    fn arg(&self) -> String {
        format!("{EPOCH}={}", self.0.display())
    }
}

impl Drop for KeyFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_form_reads_the_key_and_only_the_argument_is_deprecated() {
    let server = empty_plan().await;
    let file = KeyFile::new("privatize-forms");
    let (hex, name) = (hex::encode(KEY), base_key_fingerprint(&KEY, EPOCH));
    let typed = format!("{EPOCH}={hex}");
    let by_stdin = format!("{EPOCH}=-");
    let path = file.arg();

    for (option, value, stdin, variable) in [
        ("--base-key-file", Some(path.as_str()), "", None),
        (
            "--base-key-file",
            Some(by_stdin.as_str()),
            hex.as_str(),
            None,
        ),
        ("the variable", None, "", Some(typed.as_str())),
        ("--base-key-hex", Some(typed.as_str()), "", None),
    ] {
        let mut args = vec!["--first-use", &name];
        if let Some(value) = value {
            args.extend([option, value]);
        }
        let out = run(&server, "seal", &args, stdin, variable);
        assert!(
            out.ok && out.stdout.contains("sealed 0 claim(s)"),
            "{option}: {}",
            out.stderr
        );
        if option == "--base-key-hex" {
            for part in [
                "warning: --base-key-hex is deprecated",
                "--base-key-file EPOCH=PATH",
                "EPOCH=-",
            ] {
                assert!(out.stderr.contains(part), "{part}: {}", out.stderr);
            }
        } else {
            assert_eq!(out.stderr, "", "{option}");
        }
    }

    // The premise: a run with another key than `--first-use` names is refused.
    let other = run(
        &server,
        "seal",
        &["--first-use", &name, "--base-key-file", &by_stdin],
        &"cd".repeat(32),
        None,
    );
    assert!(
        !other.ok && other.stderr.contains("fingerprint"),
        "{}",
        other.stderr
    );
}

/// `unseal` and `reseal` have options of their own names.
#[tokio::test(flavor = "multi_thread")]
async fn each_typed_key_option_warns_by_its_own_name() {
    let server = empty_plan().await;
    let name = base_key_fingerprint(&KEY, EPOCH);
    let typed = format!("{EPOCH}={}", hex::encode(KEY));
    let old = format!("1={}", hex::encode(KEY));

    let unseal = run(&server, "unseal", &["--base-key-hex", &typed], "", None);
    assert!(unseal.ok, "{}", unseal.stderr);
    assert!(unseal.stderr.contains("warning: --base-key-hex "));

    let reseal = |new: [&str; 2], variable| {
        let args = [
            "--first-use",
            &name,
            "--old-base-key-hex",
            &old,
            new[0],
            new[1],
        ];
        // An option with no value to give is left out.
        let given = if new[0].is_empty() {
            &args[..4]
        } else {
            &args[..]
        };
        run(&server, "reseal", given, "", variable)
    };
    let both = reseal(["--new-base-key-hex", &typed], None);
    assert!(both.ok, "{}", both.stderr);
    assert!(both.stderr.contains("warning: --old-base-key-hex "));
    assert!(both.stderr.contains("warning: --new-base-key-hex "));
    let one = reseal(["", ""], Some(typed.as_str()));
    assert!(one.ok, "{}", one.stderr);
    assert!(one.stderr.contains("warning: --old-base-key-hex "));
    assert!(!one.stderr.contains("--new-base-key"), "{}", one.stderr);
}

#[tokio::test(flavor = "multi_thread")]
async fn one_standard_input_holds_one_key() {
    let server = empty_plan().await;
    let key = hex::encode(KEY);
    let name = base_key_fingerprint(&KEY, EPOCH);
    for (verb, args) in [
        (
            "unseal",
            vec!["--base-key-file", "1=-", "--base-key-file", "3=-"],
        ),
        (
            "reseal",
            vec![
                "--first-use",
                &name,
                "--old-base-key-file",
                "1=-",
                "--new-base-key-file",
                "3=-",
            ],
        ),
    ] {
        let out = run(&server, verb, &args, &key, None);
        assert!(
            !out.ok && out.stderr.contains("cannot both read standard input"),
            "{verb}: {}",
            out.stderr
        );
    }
}

/// The warning names the file, and the key file still works.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_key_file_others_can_read_is_warned_about_and_still_read() {
    let server = empty_plan().await;
    let name = base_key_fingerprint(&KEY, EPOCH);
    let file = KeyFile::new("privatize-mode");
    let path = file.arg();
    for (mode, warned) in [(0o600, false), (0o400, false), (0o640, true), (0o604, true)] {
        file.set_mode(mode);
        let args = ["--first-use", &name, "--base-key-file", &path];
        let out = run(&server, "seal", &args, "", None);
        assert!(out.ok, "mode {mode:o}: {}", out.stderr);
        if warned {
            assert!(
                out.stderr.contains("warning: the --base-key-file")
                    && out.stderr.contains("privatize-mode-")
                    && out.stderr.contains(&format!("{mode:o}")),
                "mode {mode:o}: {}",
                out.stderr
            );
        } else {
            assert_eq!(out.stderr, "", "mode {mode:o}");
        }
    }

    // A file whose name looks like a key is warned about without its name.
    let file = KeyFile::new(&hex::encode(KEY));
    file.set_mode(0o644);
    let args = ["--first-use", &name, "--base-key-file", &file.arg()];
    let out = run(&server, "seal", &args, "", None);
    assert!(
        out.ok && out.stderr.contains("looks like a key"),
        "{}",
        out.stderr
    );
}
