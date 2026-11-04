//! Integration tests: drive the real `ca-trust` binary against real `trust
//! extract` over the checked-in toy fixtures. Skips (does not fail) when
//! p11-kit's `trust` binary is unavailable, unless `CA_TRUST_REQUIRE_TRUST` is set.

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

/// With `CA_TRUST_REQUIRE_TRUST` set, a missing prerequisite fails the test
/// instead of letting it pass without verifying anything.
fn skip(reason: &str) {
    if std::env::var_os("CA_TRUST_REQUIRE_TRUST").is_some() {
        panic!("CA_TRUST_REQUIRE_TRUST is set but {reason}");
    }
    eprintln!("SKIP: {reason}");
}

macro_rules! skip_unless_trust {
    () => {
        if !trust_available() {
            skip("p11-kit `trust` not available");
            return;
        }
    };
}

fn fixtures_source() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/source")
}

/// True if we can create an unprivileged user+mount namespace (needed to
/// exercise the root `--root` bind path without real root).
fn userns_available() -> bool {
    Command::new("unshare")
        .args(["-Urm", "true"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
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

/// Build a `--root` tree, simulating the distro package laying certs into
/// p11-kit-trust's native `anchors/`/`blocklist/` layout at its default vendor
/// source path. Returns the root path.
fn make_root(scratch: &Scratch) -> PathBuf {
    let root = scratch.path().to_path_buf();
    let dst = root.join("usr/share/pki/ca-trust-source");
    copy_dir(&fixtures_source().join("trusted"), &dst.join("anchors"));
    copy_dir(&fixtures_source().join("distrusted"), &dst.join("blocklist"));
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

/// `dir_entries`, sorted, so two readdir calls can be compared. A missing
/// directory reads as empty rather than panicking, so a host lacking one of
/// p11-kit's defaults compares consistently before and after.
fn sorted_entries(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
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
        root.join("usr/share/pki/ca-trust-source/anchors/toy-root-c.crt"),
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

/// Root with `--root` is refused: binding the staged source dirs over the
/// host's would let their relative `anchors` links resolve to the host's
/// certs. Faked with `unshare -Ur` (uid 0) since the suite runs unprivileged.
#[test]
fn root_with_a_staged_root_is_refused_and_writes_nothing() {
    if !userns_available() {
        skip("unprivileged user namespaces unavailable");
        return;
    }
    let scratch = Scratch::new("root-refused");
    let root = make_root(&scratch);
    let out = Command::new("unshare")
        .args(["-Ur", BIN, "generate", "--root", root.to_str().unwrap()])
        .output()
        .expect("spawn unshare");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("as root, --root would read the host's certificates"), "{stderr}");
    assert!(!root.join("var/lib/ca-trust").exists());
}

#[test]
fn dry_run_writes_nothing_under_the_dest() {
    skip_unless_trust!();
    let scratch = Scratch::new("dry");
    let root = make_root(&scratch);

    let out = run(&["generate", "--root", root.to_str().unwrap(), "--dry-run"]);
    assert!(out.status.success(), "dry-run failed: {out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("dry-run: would swap"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        !root.join("var/lib/ca-trust").exists(),
        "dry-run must not create the dest base"
    );
}

#[test]
fn strict_check_leaves_the_dest_untouched() {
    skip_unless_trust!();
    let scratch = Scratch::new("strict-ro");
    let root = make_root(&scratch);
    let rootstr = root.to_str().unwrap();
    assert!(run(&["generate", "--root", rootstr]).status.success());

    let dest = root.join("var/lib/ca-trust");
    let old_stage = dest.join(".stage-old");
    std::fs::create_dir(&old_stage).unwrap();
    let touched = Command::new("touch")
        .args(["-d", "2 hours ago"])
        .arg(&old_stage)
        .status()
        .expect("spawn touch");
    assert!(touched.success());
    let before = sorted_entries(&dest);

    assert!(run(&["check", "--root", rootstr, "--strict"]).status.success());
    assert_eq!(sorted_entries(&dest), before, "check --strict changed the dest");
}

fn fake_trust(scratch: &Scratch, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let p = scratch.path().join("fake-trust");
    std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

fn stages_left(dest: &Path) -> Vec<String> {
    sorted_entries(dest)
        .into_iter()
        .filter(|n| n.starts_with(".stage-"))
        .collect()
}

#[test]
fn failing_trust_extract_publishes_nothing_and_cleans_its_stage() {
    let scratch = Scratch::new("trust-fails");
    let root = make_root(&scratch);
    let trust = fake_trust(&scratch, "exit 1");

    let out = Command::new(BIN)
        .args(["generate", "--root", root.to_str().unwrap()])
        .env("CA_TRUST_TRUST_BIN", &trust)
        .output()
        .expect("spawn ca-trust");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("failed: exit status: 1"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let dest = root.join("var/lib/ca-trust");
    assert!(!dest.join("live").exists());
    assert_eq!(stages_left(&dest), Vec::<String>::new());
}

#[test]
fn missing_trust_binary_is_a_clear_error() {
    let scratch = Scratch::new("trust-missing");
    let root = make_root(&scratch);

    let out = Command::new(BIN)
        .args(["generate", "--root", root.to_str().unwrap()])
        .env("CA_TRUST_TRUST_BIN", scratch.path().join("no-such-trust"))
        .output()
        .expect("spawn ca-trust");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("failed to exec"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let dest = root.join("var/lib/ca-trust");
    assert!(!dest.join("live").exists());
    assert_eq!(stages_left(&dest), Vec::<String>::new());
}

#[test]
fn unprivileged_live_generate_is_refused() {
    if running_as_root() {
        eprintln!("SKIP: running as root");
        return;
    }
    let out = run(&["generate"]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("must run as root"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn running_as_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false)
}

#[test]
fn force_swaps_even_when_live_already_matches() {
    skip_unless_trust!();
    let scratch = Scratch::new("force");
    let root = make_root(&scratch);
    let rootstr = root.to_str().unwrap();
    assert!(run(&["generate", "--root", rootstr]).status.success());

    let out = run(&["generate", "--root", rootstr, "--force"]);
    assert!(out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("(existing store)"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );

    let dry = run(&["generate", "--root", rootstr, "--dry-run"]);
    assert!(
        String::from_utf8_lossy(&dry.stdout).contains("no swap"),
        "{}",
        String::from_utf8_lossy(&dry.stdout)
    );
}

#[test]
fn empty_sources_fail_and_publish_nothing() {
    skip_unless_trust!();
    // No anchors anywhere: an empty extract is the bug signature (misfired
    // redirect, or genuinely nothing to trust). generate must fail loudly and
    // never publish a `live` store.
    let scratch = Scratch::new("empty");
    let root = scratch.path().to_path_buf();
    let out = run(&["generate", "--root", root.to_str().unwrap()]);
    assert!(
        !out.status.success(),
        "generate over empty sources must fail, not publish an empty store"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("incomplete trust store"),
        "expected a clear refusal: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !root.join("var/lib/ca-trust/live").exists(),
        "no live symlink may be published on an empty extract"
    );
}

/// `make version-check` compares the binary's `--version` against the manifest
/// before it will cut a tag, and it does so by exact string match. Pin the
/// format here so a well-meaning reword ("ca-trust version 1.2.1") fails in
/// the suite rather than at release time.
///
/// Needs no p11-kit: nothing is extracted.
#[test]
fn version_flag_reports_name_and_manifest_version() {
    let want = format!("ca-trust {}\n", env!("CARGO_PKG_VERSION"));
    for form in [["--version"], ["-V"]] {
        let out = Command::new(BIN).args(form).output().expect("run ca-trust");
        assert!(out.status.success(), "{form:?} exited {:?}", out.status.code());
        assert_eq!(String::from_utf8_lossy(&out.stdout), want, "{form:?}");
    }
}

/// The flag is accepted after a subcommand too, so `ca-trust generate -V`
/// answers rather than starting an extraction as root.
#[test]
fn version_flag_is_accepted_after_a_subcommand() {
    let out = Command::new(BIN)
        .args(["generate", "--version"])
        .output()
        .expect("run ca-trust");
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("ca-trust {}\n", env!("CARGO_PKG_VERSION"))
    );
}

fn assert_nothing_published(dest: &Path) {
    let left: Vec<String> = sorted_entries(dest)
        .into_iter()
        .filter(|n| n.starts_with("store-") || n.starts_with(".stage-") || n == "live")
        .collect();
    assert_eq!(left, Vec::<String>::new(), "rejected run wrote under {}", dest.display());
}

#[test]
fn root_unsafe_for_the_p11kit_config_is_rejected_and_writes_nothing() {
    if running_as_root() {
        eprintln!("SKIP: running as root");
        return;
    }
    let scratch = Scratch::new("unsafe-root");
    let trust = fake_trust(&scratch, "exit 0");
    for name in ["stage,paths=evil", "stage evil"] {
        let root = scratch.path().join(name);
        copy_dir(&fixtures_source().join("trusted"), &root.join("usr/share/pki/ca-trust-source/anchors"));
        let out = Command::new(BIN)
            .args(["generate", "--root", root.to_str().unwrap()])
            .env("CA_TRUST_TRUST_BIN", &trust)
            .output()
            .expect("spawn ca-trust");
        assert!(!out.status.success(), "{name:?} was accepted");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("path unsafe for p11-kit config"), "{name:?}: {stderr}");
        assert_nothing_published(&root.join("var/lib/ca-trust"));
    }
}

#[test]
fn relative_source_dir_is_rejected_and_writes_nothing() {
    if running_as_root() {
        eprintln!("SKIP: running as root");
        return;
    }
    let scratch = Scratch::new("rel-source");
    let root = make_root(&scratch);
    let trust = fake_trust(&scratch, "exit 0");
    let out = Command::new(BIN)
        .args(["generate", "--root", root.to_str().unwrap()])
        .env("CA_TRUST_TRUST_BIN", &trust)
        .env("CA_TRUST_SOURCE_DIRS", "usr/share/pki/ca-trust-source")
        .output()
        .expect("spawn ca-trust");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("is not an absolute path"), "{stderr}");
    assert_nothing_published(&root.join("var/lib/ca-trust"));
}

/// A `trust` stand-in that writes a minimal complete store, so the run reaches the publish step.
fn fake_complete_trust(scratch: &Scratch) -> PathBuf {
    fake_trust(
        scratch,
        r#"for a; do d=$a; done
case "$*" in *pem-bundle*) echo x > "$d" ;; *) mkdir "$d" && echo x > "$d/c" ;; esac"#,
    )
}

fn hold_dest_lock(dest: &Path) -> std::fs::File {
    std::fs::create_dir_all(dest).unwrap();
    let f = std::fs::File::open(dest).unwrap();
    rustix::fs::flock(&f, rustix::fs::FlockOperation::LockExclusive).unwrap();
    f
}

#[test]
fn generate_waits_for_the_dest_lock() {
    if running_as_root() {
        eprintln!("SKIP: running as root");
        return;
    }
    let scratch = Scratch::new("lock-wait");
    let root = make_root(&scratch);
    let trust = fake_complete_trust(&scratch);
    let dest = root.join("var/lib/ca-trust");
    let lock = hold_dest_lock(&dest);

    let mut child = Command::new(BIN)
        .args(["generate", "--root", root.to_str().unwrap()])
        .env("CA_TRUST_TRUST_BIN", &trust)
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("spawn ca-trust");
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert!(child.try_wait().unwrap().is_none(), "generate finished while the lock was held");
    assert_eq!(stages_left(&dest), Vec::<String>::new(), "staged before taking the lock");

    drop(lock);
    assert!(child.wait().unwrap().success());
    assert!(dest.join("live").exists());
}

#[test]
fn dry_run_ignores_the_dest_lock() {
    if running_as_root() {
        eprintln!("SKIP: running as root");
        return;
    }
    let scratch = Scratch::new("lock-dry");
    let root = make_root(&scratch);
    let trust = fake_complete_trust(&scratch);
    let _lock = hold_dest_lock(&root.join("var/lib/ca-trust"));

    let mut child = Command::new(BIN)
        .args(["generate", "--root", root.to_str().unwrap(), "--dry-run"])
        .env("CA_TRUST_TRUST_BIN", &trust)
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("spawn ca-trust");
    for _ in 0..100 {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success());
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let _ = child.kill();
    panic!("dry run blocked on the dest lock");
}
