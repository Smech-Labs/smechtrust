//! `generate` orchestration. Any failure before `swap_live` leaves the old
//! `live` untouched; only the swap commits.

use std::io;
use std::path::PathBuf;

use crate::digest::{self, StoreId};
use crate::extract;
use crate::p11config::Sources;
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
    let paths = Paths::resolve(&opts.root);

    let cfg_dir = TempDir::new("ca-trust-p11cfg")?;
    let sources = Sources::prepare(cfg_dir.path(), &paths.source_roots)?;

    let store = Store::new(&paths.dest_base);
    store.sweep_stale_stages()?;
    let stage = store.new_stage()?;

    if let Err(e) = extract::run_all(&stage, &sources) {
        let _ = crate::store::remove_tree(&stage);
        return Err(e);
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
        store.gc(opts.keep)?;
        return Ok(Outcome::Unchanged { id });
    }

    store.swap_live(&id)?;
    store.gc(opts.keep)?;
    Ok(Outcome::Swapped { id, newly_built })
}
