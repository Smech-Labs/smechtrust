//! Unprivileged redirect: point p11-kit-trust at our source dirs through a
//! transient user config, used ONLY when running as a non-root user.
//!
//! p11-kit ignores user configuration when the process runs as root, so this
//! path is never taken as root -- there the caller relies on p11-kit's stock
//! system default (live) or a private mount namespace (`--root`). The source
//! dirs already carry `anchors/`/`blocklist/` subdirs, so there is no bridge:
//! we just write a `p11-kit-trust.module` whose `paths=` names them.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// Candidate locations for `p11-kit-trust.so`. First existing wins. The module
/// currently ships in p11-kit's `data` subpackage and is slated to move to
/// `lib`; both are covered, as is Debian/Ubuntu's multiarch path (CI).
const MODULE_CANDIDATES: &[&str] = &[
    "/usr/lib64/pkcs11/p11-kit-trust.so",
    "/usr/lib/pkcs11/p11-kit-trust.so",
    "/usr/lib/x86_64-linux-gnu/pkcs11/p11-kit-trust.so",
];

pub struct Sources {
    config_home: PathBuf,
}

impl Sources {
    /// `dir` must be a private, writable temp dir. `source_dirs` are absolute
    /// p11-kit source dirs (each already holding `anchors/`/`blocklist/`);
    /// non-existent ones are skipped (a missing operator dir is not an error).
    pub fn prepare(dir: &Path, source_dirs: &[PathBuf]) -> io::Result<Sources> {
        let module_so = locate_module()?;

        // Everything below is written verbatim into the module config. A newline
        // would inject a config directive; a `:` would split the path list. Both
        // can only enter via a hostile module path or source dir, but reject
        // them so the config is never forgeable.
        check_config_safe(&module_so)?;
        let present: Vec<PathBuf> = source_dirs.iter().filter(|d| d.is_dir()).cloned().collect();
        for d in &present {
            check_config_safe(d)?;
        }
        let paths = join_paths(&present);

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
/// bytes (newline ends the value and starts a new directive), `:` (the
/// `paths=` list separator) and `,`/space (module argument separators).
fn check_config_safe(p: &Path) -> io::Result<()> {
    if p.as_os_str()
        .as_bytes()
        .iter()
        .any(|&b| b < 0x20 || b == 0x7f || b == b':' || b == b',' || b == b' ')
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
    fn rejects_paths_with_control_chars_or_separators() {
        assert!(check_config_safe(Path::new("/usr/share/pki/ca-trust-source")).is_ok());
        assert!(check_config_safe(Path::new("/tmp/a\nb")).is_err());
        assert!(check_config_safe(Path::new("/tmp/a:b")).is_err());
        assert!(check_config_safe(Path::new("/stage/a,paths=/evil")).is_err());
        assert!(check_config_safe(Path::new("/stage/a b")).is_err());
    }

    #[test]
    fn prepare_writes_module_paths_for_present_dirs_only() {
        let tmp = std::env::temp_dir().join(format!("ca-trust-p11cfg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let present = tmp.join("src/present");
        fs::create_dir_all(&present).unwrap();
        let absent = tmp.join("src/absent"); // never created
        let cfg = tmp.join("cfg");
        fs::create_dir_all(&cfg).unwrap();

        // A fake module so locate_module succeeds without the real .so.
        let fake_so = tmp.join("p11-kit-trust.so");
        fs::write(&fake_so, b"").unwrap();
        // SAFETY: single-threaded test.
        unsafe { std::env::set_var("CA_TRUST_MODULE", &fake_so) };

        Sources::prepare(&cfg, &[present.clone(), absent.clone()]).unwrap();
        let module = fs::read_to_string(cfg.join("pkcs11/modules/p11-kit-trust.module")).unwrap();
        assert!(module.contains(&format!("paths={}", present.display())), "{module}");
        assert!(
            !module.contains(&absent.display().to_string()),
            "absent source dir must not appear: {module}"
        );

        unsafe { std::env::remove_var("CA_TRUST_MODULE") };
        fs::remove_dir_all(&tmp).unwrap();
    }
}
