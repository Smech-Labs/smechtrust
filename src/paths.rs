//! Resolve source and dest paths under an optional `--root` (`/` for the live
//! system, a staged tree for compose).
//!
//! The on-disk layout is `{usr/share,etc}/ca-certs/{trusted,distrusted}`. The
//! `trusted`/`distrusted` dirs are bridged to p11-kit's `anchors`/`blocklist`
//! convention in `p11config`.

use std::path::{Path, PathBuf};

pub struct Paths {
    /// Vendor (`usr/share/ca-certs`) before operator (`etc/ca-certs`).
    pub source_roots: Vec<PathBuf>,
    pub dest_base: PathBuf,
}

impl Paths {
    pub fn resolve(root: &Path) -> Paths {
        Paths {
            source_roots: vec![
                join_under(root, "usr/share/ca-certs"),
                join_under(root, "etc/ca-certs"),
            ],
            dest_base: join_under(root, "var/lib/ca-trust"),
        }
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
        let p = Paths::resolve(Path::new("/"));
        assert_eq!(p.source_roots[0], PathBuf::from("/usr/share/ca-certs"));
        assert_eq!(p.source_roots[1], PathBuf::from("/etc/ca-certs"));
        assert_eq!(p.dest_base, PathBuf::from("/var/lib/ca-trust"));
    }

    #[test]
    fn root_override_relocates_everything() {
        let p = Paths::resolve(Path::new("/stage/img"));
        assert_eq!(
            p.source_roots[0],
            PathBuf::from("/stage/img/usr/share/ca-certs")
        );
        assert_eq!(p.source_roots[1], PathBuf::from("/stage/img/etc/ca-certs"));
        assert_eq!(p.dest_base, PathBuf::from("/stage/img/var/lib/ca-trust"));
    }
}
