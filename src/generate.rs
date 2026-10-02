//! `generate` orchestration; only `swap_live` commits, so any earlier failure leaves `live` untouched.

use std::io;
use std::path::{Path, PathBuf};

use crate::digest::{self, StoreId};
use crate::extract::{self, Redirect};
use crate::p11config;
use crate::paths::Paths;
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
    let paths = Paths::resolve(&opts.root)?;

    // Decide the redirect up front; the TempDir (user-config case only) must
    // outlive the extraction, so keep it bound for the whole function.
    let _guard;
    let redirect = match choose_redirect(&opts.root)? {
        Chosen::SystemDefault => {
            _guard = None;
            Redirect::SystemDefault
        }
        Chosen::UserConfig(cfg) => {
            p11config::prepare(cfg.path(), &paths.source_roots)?;
            let home = cfg.path().to_path_buf();
            _guard = Some(cfg);
            Redirect::UserConfig(home)
        }
    };

    let store = Store::new(&paths.dest_base);
    let dry_stage;
    // Held to the end of run: an earlier run swapping last would publish an older trust set.
    let _lock;
    let stage = if opts.dry_run {
        dry_stage = TempDir::new("ca-trust-dry-run")?;
        dry_stage.path().to_path_buf()
    } else {
        _lock = store.lock()?;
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

enum Chosen {
    SystemDefault,
    UserConfig(TempDir),
}

/// `getuid` (not `geteuid`) mirrors p11-kit's own gate on honouring user config.
/// Root with `--root` is refused: p11-kit ignores user config as root, and
/// binding the staged source dirs over the host's lets their relative
/// `anchors -> ../../ca-certs/trusted` links resolve to the HOST's certs.
fn choose_redirect(root: &Path) -> io::Result<Chosen> {
    let is_root = rustix::process::getuid().is_root();
    let live = root == Path::new("/");

    match (is_root, live) {
        (true, true) => Ok(Chosen::SystemDefault),
        (true, false) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "as root, --root would read the host's certificates rather than the tree's; \
             run it unprivileged, or install into the tree with `pkg install --root`, \
             whose trigger builds the store inside it",
        )),
        (false, true) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "must run as root to build the live trust store; \
             pass --root <dir> to build a staged tree unprivileged",
        )),
        (false, false) => Ok(Chosen::UserConfig(TempDir::new("ca-trust-p11cfg")?)),
    }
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
}
