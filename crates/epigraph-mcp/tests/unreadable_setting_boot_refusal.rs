#![cfg(unix)]
//! A setting whose default is the weaker mode, or sends text to another
//! service, is refused at start when its value is not Unicode: never read as
//! unset, and named without its value. On every transport, through the
//! compiled binary; the DSN names a port nothing listens on.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::process::Command;

fn boot(args: &[&str], var: &str, value: &[u8]) -> (Option<i32>, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_epigraph-mcp-full"))
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("RUST_LOG", "warn")
        .env(var, OsStr::from_bytes(value))
        .args([
            "--database-url",
            "postgres://nobody:nothing@127.0.0.1:1/unreachable",
        ])
        .args(args)
        .current_dir(std::env::temp_dir())
        .output()
        .expect("run epigraph-mcp-full");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn an_unreadable_guard_or_endpoint_stops_the_start() {
    let listen = [
        "--listen",
        "127.0.0.1:0",
        "--jwt-secret",
        "a-test-secret-that-is-long-enough-for-the-gate-0123456789",
    ];
    for (var, value) in [
        ("EPIGRAPH_COMPOUND_WRITE_GUARD", "refuse"),
        ("EPIGRAPH_CONTRADICT_COMPOUND_GUARD", "refuse"),
        ("EPIGRAPH_ATOM_FOLD", "aef"),
        ("EPIGRAPH_BP_APPLY", "off"),
        ("RERANK_ENDPOINT", "https://MARKER.invalid/"),
    ] {
        for args in [&[][..], &listen] {
            let refusal = format!("ERROR: {var} is set, but its value is not valid Unicode");
            let (code, stdout, stderr) = boot(args, var, &[value.as_bytes(), b"\xff"].concat());
            assert_eq!(code, Some(1), "{var}: {stderr}");
            assert!(stderr.contains(&refusal), "{var}: {stderr}");
            assert!(!stderr.contains("MARKER"), "{var}: {stderr}");
            assert!(stdout.is_empty(), "{var}: {stdout}");
            // The control: the readable value is not refused.
            let (_, _, stderr) = boot(args, var, value.as_bytes());
            assert!(!stderr.contains(&refusal), "{var}: {stderr}");
        }
    }
}
