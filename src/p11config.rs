//! Aim p11-kit-trust at our source dirs, independent of how p11-kit was built.
//! Two parts, both in one private temp dir:
//!
//! 1. Source bridge. The on-disk layout uses `trusted/` and `distrusted/`, but
//!    p11-kit-trust reads `anchors/` and `blocklist/` subdirs (verified against
//!    0.26.2). We bridge them with a tree of symlinks: name plumbing only, and
//!    it relocates under `--root`.
//!
//! 2. Module config. p11-kit reads `$XDG_CONFIG_HOME/pkcs11/modules/*.module`;
//!    a file named `p11-kit-trust.module` overrides the system trust module. We
//!    set its search paths via the `x-init-reserved:` init arg
//!    (`paths=<dir>:<dir>`).

use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

/// Candidate locations for `p11-kit-trust.so`. First existing wins. The module
/// currently ships in p11-kit's `data` subpackage and is slated to move to
/// `lib`; both are covered, as is Debian/Ubuntu's multiarch path (CI).
const MODULE_CANDIDATES: &[&str] = &[
    "/usr/lib64/pkcs11/p11-kit-trust.so",
    "/usr/lib/pkcs11/p11-kit-trust.so",
    "/usr/lib/x86_64-linux-gnu/pkcs11/p11-kit-trust.so",
];

// On-disk subdir names, bridged to p11-kit's anchors/blocklist convention.
const TRUSTED: &str = "trusted";
const DISTRUSTED: &str = "distrusted";
const ANCHORS: &str = "anchors";
const BLOCKLIST: &str = "blocklist";

pub struct Sources {
    config_home: PathBuf,
}

impl Sources {
    /// `dir` must be a private, writable temp dir.
    pub fn prepare(dir: &Path, source_roots: &[PathBuf]) -> io::Result<Sources> {
        let bridged = build_bridge(dir, source_roots)?;
        let module_so = locate_module()?;

        // Everything below is written verbatim into the module config. A newline
        // would inject a config directive; a `:` would split the path list. Both
        // can only enter via a hostile TMPDIR or module path, but reject them so
        // the config is never forgeable.
        check_config_safe(&module_so)?;
        for b in &bridged {
            check_config_safe(b)?;
        }
        let paths = join_paths(&bridged);

        let modules_dir = dir.join("pkcs11").join("modules");
        fs::create_dir_all(&modules_dir)?;

        // `x-init-reserved` is appended with `,verbose=yes` when `trust -v` is
        // used, so keep it a single `key=value` token with no trailing comma.
        let mut contents = OsString::from("module: ");
        contents.push(module_so);
        contents.push("\nx-init-reserved: paths=");
        contents.push(&paths);
        contents.push("\n");
        fs::write(modules_dir.join("p11-kit-trust.module"), contents.as_encoded_bytes())?;

        Ok(Sources {
            config_home: dir.to_path_buf(),
        })
    }

    pub fn config_home(&self) -> &Path {
        &self.config_home
    }
}

/// One synthetic dir per source root, with `anchors`/`blocklist` symlinked to
/// the root's `trusted`/`distrusted`. A root with neither is skipped (a missing
/// `/etc/ca-certs` is not an error). Returns the dirs to feed to `paths=`.
fn build_bridge(dir: &Path, source_roots: &[PathBuf]) -> io::Result<Vec<PathBuf>> {
    let bridge_root = dir.join("sources");
    let mut out = Vec::new();

    for (i, root) in source_roots.iter().enumerate() {
        let trusted = root.join(TRUSTED);
        let distrusted = root.join(DISTRUSTED);
        let has_trusted = trusted.is_dir();
        let has_distrusted = distrusted.is_dir();
        if !has_trusted && !has_distrusted {
            continue;
        }

        let syn = bridge_root.join(i.to_string());
        fs::create_dir_all(&syn)?;
        // Absolute symlink targets: `--root` may be a relative path, and the
        // synthetic dir lives elsewhere, so a relative link would dangle.
        if has_trusted {
            symlink(trusted.canonicalize()?, syn.join(ANCHORS))?;
        }
        if has_distrusted {
            symlink(distrusted.canonicalize()?, syn.join(BLOCKLIST))?;
        }
        out.push(syn);
    }

    Ok(out)
}

/// Locate `p11-kit-trust.so`. Prefer `$CA_TRUST_MODULE` (test/override hook),
/// else the first existing candidate.
fn locate_module() -> io::Result<PathBuf> {
    if let Some(p) = std::env::var_os("CA_TRUST_MODULE") {
        let p = PathBuf::from(p);
        if p.exists() {
            return Ok(p);
        }
    }
    MODULE_CANDIDATES
        .iter()
        .map(PathBuf::from)
        .find(|p| p.exists())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "p11-kit-trust.so not found in known locations; \
                 set CA_TRUST_MODULE to override",
            )
        })
}

/// Reject paths that can't be written safely into the module config: control
/// bytes (newline ends the value and starts a new directive) and `:` (the
/// `paths=` list separator).
fn check_config_safe(p: &Path) -> io::Result<()> {
    if p.as_os_str()
        .as_bytes()
        .iter()
        .any(|&b| b < 0x20 || b == 0x7f || b == b':')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path unsafe for p11-kit config: {}", p.display()),
        ));
    }
    Ok(())
}

/// Join paths with `:` for the `paths=` module arg, preserving non-UTF-8 bytes.
fn join_paths(roots: &[PathBuf]) -> OsString {
    let mut out = OsString::new();
    for (i, r) in roots.iter().enumerate() {
        if i > 0 {
            out.push(":");
        }
        out.push(r);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joins_paths_with_colon() {
        let roots = vec![PathBuf::from("/a/b"), PathBuf::from("/c/d")];
        assert_eq!(join_paths(&roots), OsString::from("/a/b:/c/d"));
    }

    #[test]
    fn bridge_maps_trusted_and_distrusted() {
        let tmp = std::env::temp_dir().join(format!("ca-trust-bridge-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let root = tmp.join("usr/share/ca-certs");
        fs::create_dir_all(root.join(TRUSTED)).unwrap();
        fs::create_dir_all(root.join(DISTRUSTED)).unwrap();
        fs::write(root.join(TRUSTED).join("a.crt"), b"x").unwrap();

        let cfg = tmp.join("cfg");
        fs::create_dir_all(&cfg).unwrap();
        let bridged = build_bridge(&cfg, std::slice::from_ref(&root)).unwrap();

        assert_eq!(bridged.len(), 1);
        let anchors = bridged[0].join(ANCHORS);
        let blocklist = bridged[0].join(BLOCKLIST);
        assert!(anchors.join("a.crt").exists(), "anchors must reach trusted certs");
        assert_eq!(fs::read_link(&anchors).unwrap(), root.join(TRUSTED).canonicalize().unwrap());
        assert_eq!(fs::read_link(&blocklist).unwrap(), root.join(DISTRUSTED).canonicalize().unwrap());

        fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn rejects_paths_with_control_chars_or_colon() {
        assert!(check_config_safe(Path::new("/tmp/ok/sources/0")).is_ok());
        assert!(check_config_safe(Path::new("/tmp/a\nb")).is_err());
        assert!(check_config_safe(Path::new("/tmp/a:b")).is_err());
    }

    #[test]
    fn bridge_includes_root_with_only_one_subdir() {
        // A root with just `trusted/` (no `distrusted/`) must still be bridged.
        let tmp = std::env::temp_dir().join(format!("ca-trust-bridge-one-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let root = tmp.join("etc/ca-certs");
        fs::create_dir_all(root.join(TRUSTED)).unwrap();
        let cfg = tmp.join("cfg");
        fs::create_dir_all(&cfg).unwrap();

        let bridged = build_bridge(&cfg, std::slice::from_ref(&root)).unwrap();
        assert_eq!(bridged.len(), 1, "root with only trusted/ must be bridged");
        assert!(bridged[0].join(ANCHORS).exists());
        assert!(!bridged[0].join(BLOCKLIST).exists(), "no blocklist when no distrusted/");
        fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn bridge_skips_root_with_no_subdirs() {
        let tmp = std::env::temp_dir().join(format!("ca-trust-bridge-skip-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let absent = tmp.join("etc/ca-certs"); // does not exist
        let cfg = tmp.join("cfg");
        fs::create_dir_all(&cfg).unwrap();
        let bridged = build_bridge(&cfg, &[absent]).unwrap();
        assert!(bridged.is_empty());
        fs::remove_dir_all(&tmp).unwrap();
    }
}
