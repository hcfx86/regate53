//! The binary run as a process, for what `main` does before `run`, which
//! the public API doesn't reach.

// `clippy.toml`'s test allowances don't reach integration tests.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

const BINARY: &str = env!("CARGO_BIN_EXE_regate53");

/// Long enough for a check on a loaded machine, short enough that a binary
/// serving instead of exiting fails the test rather than hanging it.
const EXIT_DEADLINE: Duration = Duration::from_secs(10);

/// Runs the binary to completion, killing it and failing the test if it
/// is still running at the deadline.
fn run_to_exit(args: &[&str]) -> Output {
    let mut child = Command::new(BINARY)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn regate53");
    let deadline = Instant::now() + EXIT_DEADLINE;
    while child.try_wait().expect("poll regate53").is_none() {
        if Instant::now() > deadline {
            child.kill().expect("kill regate53");
            panic!("regate53 {args:?} still running after {EXIT_DEADLINE:?}");
        }
        sleep(Duration::from_millis(20));
    }
    child.wait_with_output().expect("collect regate53's output")
}

/// A file in Cargo's scratch directory for integration tests.
fn scratch_file(name: &str, contents: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    fs::write(&path, contents).expect("write scratch file");
    path
}

#[test]
fn check_config_reports_a_valid_file_and_exits() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/regate53.example.toml");

    let output = run_to_exit(&["--config", path, "--check-config"]);

    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!("config file `{path}` is valid\n"),
    );
    assert!(output.stderr.is_empty(), "{output:?}");
}

#[test]
fn check_config_fails_on_an_invalid_file() {
    let path = scratch_file("check-config-invalid.toml", "[server]\nlisten = []\n");

    let output = run_to_exit(&["--config", path.to_str().unwrap(), "--check-config"]);

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).starts_with("failed to load config: "),
        "{output:?}",
    );
}
