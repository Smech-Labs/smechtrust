//! Integration tests: drive the real `ca-trust` binary against real `trust
//! extract` over the checked-in toy fixtures. Skips (does not fail) when
//! p11-kit's `trust` binary is unavailable, so `cargo test` still works on
//! hosts without p11-kit; CI installs p11-kit and exercises these for real.

use std::path::{Path, PathBuf};
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_ca-trust");

/// True if the p11-kit `trust` tool is on PATH. Without it the integration
/// tests can only no-op.
fn trust_available() -> bool {
    Command::new("trust")
        .arg("extract")
        .arg("--help")
        .output()
        .map(|o| o.status.success() || o.status.code() == Some(2))
        .unwrap_or(false)
}

macro_rules! skip_unless_trust {
    () => {
        if !trust_available() {
            eprintln!("SKIP: p11-kit `trust` not available");
            return;
        }
    };
}

fn fixtures_source() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/source")
}

/// A scratch dir removed on drop, with the read-only-dir cleanup that
/// `trust extract` output requires.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let p = std::env::temp_dir().join(format!(
            "ca-trust-it-{}-{}-{}",
            name,
            std::process::id(),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = remove_tree(&p);
        std::fs::create_dir_all(&p).unwrap();
        Scratch(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = remove_tree(&self.0);
    }
}

static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Recursive remove that restores the write bit (trust output dirs are 0555).
fn remove_tree(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if !meta.is_dir() {
        return std::fs::remove_file(path);
    }
    let mode = std::fs::metadata(path)?.permissions().mode();
    if mode & 0o200 == 0 {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode | 0o700))?;
    }
    for e in std::fs::read_dir(path)? {
        remove_tree(&e?.path())?;
    }
    std::fs::remove_dir(path)
}

/// Build a `--root` tree: copy fixture trusted/distrusted into
/// `usr/share/ca-certs`. Returns the root path.
fn make_root(scratch: &Scratch) -> PathBuf {
    let root = scratch.path().to_path_buf();
    let dst = root.join("usr/share/ca-certs");
    copy_dir(&fixtures_source().join("trusted"), &dst.join("trusted"));
    copy_dir(&fixtures_source().join("distrusted"), &dst.join("distrusted"));
    root
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
    }
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(BIN).args(args).output().expect("spawn ca-trust")
}

fn dir_entries(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

fn count_certs(pem: &Path) -> usize {
    String::from_utf8_lossy(&std::fs::read(pem).unwrap())
        .matches("BEGIN CERTIFICATE")
        .count()
}

#[test]
fn generate_produces_expected_store() {
    skip_unless_trust!();
    let scratch = Scratch::new("gen");
    let root = make_root(&scratch);

    let out = run(&["generate", "--root", root.to_str().unwrap()]);
    assert!(out.status.success(), "generate failed: {out:?}");

    let live = root.join("var/lib/ca-trust/live");
    assert!(live.exists(), "live symlink missing");

    // ca-roots.pem: exactly the two trusted anchors, not the distrusted CA.
    assert_eq!(count_certs(&live.join("ca-roots.pem")), 2);

    // certs/ (ca-anchors): the two roots, and NOT the distrusted CA.
    let certs = dir_entries(&live.join("certs"));
    assert!(certs.iter().any(|n| n.contains("Toy_Root_A")), "{certs:?}");
    assert!(certs.iter().any(|n| n.contains("Toy_Root_B")), "{certs:?}");
    assert!(
        !certs.iter().any(|n| n.contains("Distrusted")),
        "distrusted CA must not appear in anchors: {certs:?}"
    );

    // openssl/ (trust-policy): the distrust folded in as a reject entry.
    let openssl = dir_entries(&live.join("openssl"));
    assert!(
        openssl.iter().any(|n| n.contains("Distrusted")),
        "distrust missing from openssl dir: {openssl:?}"
    );
}

#[test]
fn second_generate_is_idempotent_and_reproducible() {
    skip_unless_trust!();
    let scratch = Scratch::new("idem");
    let root = make_root(&scratch);
    let rootstr = root.to_str().unwrap();

    let first = run(&["generate", "--root", rootstr]);
    assert!(first.status.success());
    let id1 = std::fs::read_link(root.join("var/lib/ca-trust/live")).unwrap();

    let second = run(&["generate", "--root", rootstr]);
    assert!(second.status.success());
    let id2 = std::fs::read_link(root.join("var/lib/ca-trust/live")).unwrap();

    // Repro gate: same sources give a byte-identical store and the same id.
    assert_eq!(id1, id2, "store id must be stable across runs");
    assert!(
        String::from_utf8_lossy(&second.stdout).contains("unchanged"),
        "second run should skip the swap: {}",
        String::from_utf8_lossy(&second.stdout)
    );
}

#[test]
fn check_passes_then_strict_detects_drift() {
    skip_unless_trust!();
    let scratch = Scratch::new("check");
    let root = make_root(&scratch);
    let rootstr = root.to_str().unwrap();

    assert!(run(&["generate", "--root", rootstr]).status.success());
    assert!(
        run(&["check", "--root", rootstr]).status.success(),
        "check should pass on a fresh store"
    );
    assert!(
        run(&["check", "--root", rootstr, "--strict"]).status.success(),
        "strict check should pass when up to date"
    );

    // Add a distinct source anchor without regenerating; strict must fail.
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/extra/toy-root-c.crt"),
        root.join("usr/share/ca-certs/trusted/toy-root-c.crt"),
    )
    .unwrap();
    // Plain check still passes (store is structurally intact)...
    assert!(run(&["check", "--root", rootstr]).status.success());
    // ...but strict detects the staleness.
    assert!(
        !run(&["check", "--root", rootstr, "--strict"]).status.success(),
        "strict check should fail on drift"
    );
}

#[test]
fn missing_source_dirs_are_not_an_error() {
    skip_unless_trust!();
    // No anchors/blocklist at all: generate must still succeed (empty trust).
    let scratch = Scratch::new("empty");
    let root = scratch.path().to_path_buf();
    let out = run(&["generate", "--root", root.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "generate over empty sources should succeed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(root.join("var/lib/ca-trust/live").exists());
}
