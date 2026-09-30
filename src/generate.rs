//! `generate` orchestration. Any failure before `swap_live` leaves the old
//! `live` untouched; only the swap commits.
//!
//! How p11-kit is redirected at our sources is decided here, by privilege:
//!   - root, live (`--root=/`): stock p11-kit already scans the default dirs.
//!   - root, `--root`:          private mount namespace binding the staged dirs.
//!   - non-root, `--root`:      transient user config (p11-kit honours it).
//!   - non-root, live:          refused -- can't build the live store as a user.
//!
//! Root never drops privileges, so the trust bytes stay root-owned throughout.

use std::io;
use std::path::{Path, PathBuf};

use crate::digest::{self, StoreId};
use crate::extract::{self, Redirect};
use crate::p11config::Sources;
use crate::paths::{self, Paths};
use crate::store::Store;
use crate::tmpdir::TempDir;

pub struct Options {
    pub root: PathBuf,
    pub force: bool,
    pub dry_run: bool,
    pub keep: usize,
}

pub enum Outcome {
    /// `would_swap` says whether a real run would repoint `live`.
    DryRun { id: StoreId, would_swap: bool },
    Unchanged { id: StoreId },
    /// `newly_built` is false when an identical store already existed and only
    /// the symlink moved.
    Swapped { id: StoreId, newly_built: bool },
}

pub fn run(opts: &Options) -> io::Result<Outcome> {
    let paths = Paths::resolve(&opts.root);

    // Decide the redirect up front; the TempDir (user-config case only) must
    // outlive the extraction, so keep it bound for the whole function.
    let _guard;
    let redirect = match choose_redirect(&opts.root)? {
        Chosen::SystemDefault => Redirect::SystemDefault,
        Chosen::Namespace(binds, empty) => {
            _guard = empty;
            Redirect::Namespace(binds)
        }
        Chosen::UserConfig(cfg) => {
            let sources = Sources::prepare(cfg.path(), &paths.source_roots)?;
            let home = sources.config_home().to_path_buf();
            _guard = Some(cfg);
            Redirect::UserConfig(home)
        }
    };

    let store = Store::new(&paths.dest_base);
    let dry_stage;
    let stage = if opts.dry_run {
        dry_stage = TempDir::new("ca-trust-dry-run")?;
        dry_stage.path().to_path_buf()
    } else {
        store.sweep_stale_stages()?;
        store.new_stage()?
    };

    if let Err(e) = extract::run_all(&stage, &redirect) {
        let _ = crate::store::remove_tree(&stage);
        return Err(e);
    }

    // Refuse to publish an incomplete/empty store -- the signature of a misfired
    // redirect or genuinely nothing to trust. This gate runs before finalize
    // and swap, so `--force` cannot push an empty store live.
    if let Err(e) = crate::store::verify_complete(&stage) {
        let _ = crate::store::remove_tree(&stage);
        return Err(io::Error::new(
            e.kind(),
            format!("refusing to publish an incomplete trust store: {e}"),
        ));
    }

    let id = digest::tree_id(&stage)?;
    let live = store.live_id()?;
    let would_swap = opts.force || live.as_ref() != Some(&id);

    if opts.dry_run {
        let _ = crate::store::remove_tree(&stage);
        return Ok(Outcome::DryRun { id, would_swap });
    }

    let finalized = store.finalize(&stage, &id)?;
    let newly_built = matches!(finalized, crate::store::Finalized::Created);

    if !would_swap {
        gc_best_effort(&store, opts.keep);
        return Ok(Outcome::Unchanged { id });
    }

    store.swap_live(&id)?;
    gc_best_effort(&store, opts.keep);
    Ok(Outcome::Swapped { id, newly_built })
}

/// Runs after the commit point, so a failure must not report the update as failed.
fn gc_best_effort(store: &Store, keep: usize) -> bool {
    match store.gc(keep) {
        Ok(_) => true,
        Err(e) => {
            eprintln!("ca-trust: warning: removing old stores failed: {e}");
            false
        }
    }
}

type Binds = Vec<(PathBuf, PathBuf)>;

enum Chosen {
    SystemDefault,
    Namespace(Binds, Option<TempDir>),
    UserConfig(TempDir),
}

/// Pick the redirect mechanism from privilege and `--root`. The four cases are
/// the ones documented at the top of this module. `getuid` (not `geteuid`)
/// mirrors p11-kit's own "am I root?" gate, so our choice matches whether it
/// will honour user config.
fn choose_redirect(root: &Path) -> io::Result<Chosen> {
    let is_root = rustix::process::getuid().is_root();
    let live = root == Path::new("/");

    match (is_root, live) {
        (true, true) => Ok(Chosen::SystemDefault),
        (true, false) => {
            let (binds, empty) = namespace_binds(paths::bind_pairs(root))?;
            Ok(Chosen::Namespace(binds, empty))
        }
        (false, true) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "must run as root to build the live trust store; \
             pass --root <dir> to build a staged tree unprivileged",
        )),
        (false, false) => Ok(Chosen::UserConfig(TempDir::new("ca-trust-p11cfg")?)),
    }
}

/// Bind pairs for the root `--root` namespace. A staged dir absent from the
/// tree gets an empty dir bound over its host mountpoint, so the host's own
/// anchors never leak into the staged store; one present without a host
/// mountpoint to bind over fails loudly rather than silently dropping anchors.
fn namespace_binds(pairs: Binds) -> io::Result<(Binds, Option<TempDir>)> {
    let mut binds = Vec::new();
    let mut empty: Option<TempDir> = None;
    for (staged, target) in pairs {
        if !staged.is_dir() {
            if target.is_dir() {
                if empty.is_none() {
                    empty = Some(TempDir::new("ca-trust-empty")?);
                }
                if let Some(mask) = &empty {
                    binds.push((mask.path().to_path_buf(), target));
                }
            }
            continue;
        }
        if !target.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "staged sources at {} but no host mountpoint {} to bind over",
                    staged.display(),
                    target.display()
                ),
            ));
        }
        binds.push((staged.canonicalize()?, target));
    }
    Ok((binds, empty))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gc_failure_is_a_warning_not_an_error() {
        let missing = std::env::temp_dir().join(format!("ca-trust-gc-missing-{}", std::process::id()));
        let store = Store::new(&missing);
        assert!(store.gc(1).is_err(), "gc on a missing dest must fail, or this asserts nothing");
        assert!(!gc_best_effort(&store, 1));
    }

    #[test]
    fn namespace_binds_mask_host_dirs_the_tree_lacks() {
        let tmp = TempDir::new("ca-trust-binds-test").unwrap();
        let staged = tmp.path().join("staged");
        let host = tmp.path().join("host");
        std::fs::create_dir_all(staged.join("present")).unwrap();
        std::fs::create_dir_all(host.join("present")).unwrap();
        std::fs::create_dir_all(host.join("masked")).unwrap();

        let (binds, empty) = namespace_binds(vec![
            (staged.join("present"), host.join("present")),
            (staged.join("masked"), host.join("masked")),
            (staged.join("neither"), host.join("neither")),
        ])
        .unwrap();
        let empty = empty.expect("an absent staged dir needs an empty mask");
        assert_eq!(
            binds,
            vec![
                (staged.join("present").canonicalize().unwrap(), host.join("present")),
                (empty.path().to_path_buf(), host.join("masked")),
            ]
        );
        assert_eq!(std::fs::read_dir(empty.path()).unwrap().count(), 0);
    }

    #[test]
    fn namespace_binds_fail_without_a_host_mountpoint() {
        let tmp = TempDir::new("ca-trust-binds-test").unwrap();
        let staged = tmp.path().join("staged");
        std::fs::create_dir_all(&staged).unwrap();
        let err = namespace_binds(vec![(staged, tmp.path().join("no-host"))]).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn namespace_binds_need_no_mask_when_every_dir_is_staged() {
        let tmp = TempDir::new("ca-trust-binds-test").unwrap();
        let (binds, empty) = namespace_binds(vec![(tmp.path().to_path_buf(), tmp.path().to_path_buf())]).unwrap();
        assert_eq!(binds.len(), 1);
        assert!(empty.is_none());
    }
}
