//! Embeds the version reported by `git describe` as `GIT_VERSION`.

use std::path::Path;
use std::process::Command;

fn main() {
    let version = git(&["describe", "--tags", "--always", "--dirty"]).unwrap_or_else(|| {
        println!("cargo::warning=`git describe` failed, using the Cargo.toml version");
        env!("CARGO_PKG_VERSION").to_owned()
    });
    println!("cargo::rustc-env=GIT_VERSION={version}");

    rerun_if_version_may_change();
}

/// Makes Cargo rerun this script whenever the described version may have
/// changed, so builds never report a stale one.
fn rerun_if_version_may_change() {
    // Edits to tracked files make the tree dirty.
    for path in ["src", "Cargo.toml", "Cargo.lock"] {
        println!("cargo::rerun-if-changed={path}");
    }

    // HEAD and the index are per worktree, refs are shared; ask git for both.
    let per_worktree = git(&["rev-parse", "--git-dir"])
        .into_iter()
        .flat_map(|dir| ["HEAD", "index"].map(|file| Path::new(&dir).join(file)));
    let shared = git(&["rev-parse", "--git-common-dir"])
        .into_iter()
        .flat_map(|dir| ["refs", "packed-refs"].map(|file| Path::new(&dir).join(file)));

    // Cargo reruns on every build if a watched path doesn't exist.
    for path in per_worktree.chain(shared).filter(|path| path.exists()) {
        println!("cargo::rerun-if-changed={}", path.display());
    }
}

/// `None` if git is missing, fails, or prints nothing.
fn git(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8(output.stdout).ok()?;
    let stdout = stdout.trim();
    (!stdout.is_empty()).then(|| stdout.to_owned())
}
