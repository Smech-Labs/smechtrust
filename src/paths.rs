//! Source and dest paths, relocated under `--root`.

use std::io;
use std::path::{Path, PathBuf};

/// p11-kit-trust's compiled-in default source dirs, operator (`/etc`) before
/// vendor (`/usr/share`), matching its `create_tokens_inlock: using paths:`
/// debug line. These must track the target distro's p11-kit build; override
/// with `$CA_TRUST_SOURCE_DIRS` (colon-separated, absolute) for a build with
/// different defaults or for testing.
const DEFAULT_SOURCE_DIRS: &[&str] = &[
    "/etc/pki/ca-trust/source",
    "/usr/share/pki/ca-trust-source",
];

pub struct Paths {
    /// Absolute source dirs, relocated under `--root`.
    pub source_roots: Vec<PathBuf>,
    pub dest_base: PathBuf,
}

impl Paths {
    pub fn resolve(root: &Path) -> io::Result<Paths> {
        Ok(Paths {
            source_roots: source_dir_list()?
                .iter()
                .map(|d| join_under(root, d))
                .collect(),
            dest_base: join_under(root, "var/lib/ca-trust"),
        })
    }
}

/// `(staged source dir, host default mountpoint)` pairs for the root `--root`
/// mount-namespace bind: bind each staged dir over the host default p11-kit
/// scans, so stock p11-kit reads the staged tree without any config.
pub fn bind_pairs(root: &Path) -> io::Result<Vec<(PathBuf, PathBuf)>> {
    Ok(source_dir_list()?
        .into_iter()
        .map(|d| (join_under(root, &d), PathBuf::from(&d)))
        .collect())
}

/// The configured source dirs (absolute, leading `/`), from the environment
/// override if set, else the compiled defaults.
fn source_dir_list() -> io::Result<Vec<String>> {
    parse_source_dirs(std::env::var("CA_TRUST_SOURCE_DIRS").ok().as_deref())
}

/// A relative entry would become a relative bind target, so it is refused.
fn parse_source_dirs(var: Option<&str>) -> io::Result<Vec<String>> {
    match var {
        Some(v) if !v.is_empty() => v
            .split(':')
            .map(|d| {
                if d.starts_with('/') {
                    Ok(d.to_string())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("CA_TRUST_SOURCE_DIRS entry {d:?} is not an absolute path"),
                    ))
                }
            })
            .collect(),
        _ => Ok(DEFAULT_SOURCE_DIRS.iter().map(|s| s.to_string()).collect()),
    }
}

/// `join_under("/", "a/b")` is `/a/b`; `join_under("/stage", "a/b")` is
/// `/stage/a/b`.
fn join_under(root: &Path, rel: &str) -> PathBuf {
    root.join(rel.trim_start_matches('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_slash_is_absolute_system_paths() {
        let p = Paths::resolve(Path::new("/")).unwrap();
        assert_eq!(p.source_roots[0], PathBuf::from("/etc/pki/ca-trust/source"));
        assert_eq!(
            p.source_roots[1],
            PathBuf::from("/usr/share/pki/ca-trust-source")
        );
        assert_eq!(p.dest_base, PathBuf::from("/var/lib/ca-trust"));
    }

    #[test]
    fn root_override_relocates_everything() {
        let p = Paths::resolve(Path::new("/stage/img")).unwrap();
        assert_eq!(
            p.source_roots[0],
            PathBuf::from("/stage/img/etc/pki/ca-trust/source")
        );
        assert_eq!(
            p.source_roots[1],
            PathBuf::from("/stage/img/usr/share/pki/ca-trust-source")
        );
        assert_eq!(p.dest_base, PathBuf::from("/stage/img/var/lib/ca-trust"));
    }

    #[test]
    fn bind_pairs_map_staged_over_host_default() {
        let pairs = bind_pairs(Path::new("/stage")).unwrap();
        assert_eq!(
            pairs[1],
            (
                PathBuf::from("/stage/usr/share/pki/ca-trust-source"),
                PathBuf::from("/usr/share/pki/ca-trust-source"),
            )
        );
    }

    #[test]
    fn source_dirs_must_be_absolute() {
        assert_eq!(parse_source_dirs(Some("/a:/b")).unwrap(), ["/a", "/b"]);
        assert_eq!(parse_source_dirs(Some("")).unwrap(), DEFAULT_SOURCE_DIRS);
        assert_eq!(parse_source_dirs(None).unwrap(), DEFAULT_SOURCE_DIRS);
        for bad in ["certs", "/a:certs", "/a::/b"] {
            let e = parse_source_dirs(Some(bad)).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{bad}");
        }
    }
}
