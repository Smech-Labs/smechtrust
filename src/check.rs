//! `check` verifies `live` resolves to a complete store. `--strict` also
//! recomputes the output and fails if it is stale. Never touches `live`.

use std::io;
use std::path::PathBuf;

use crate::digest::StoreId;
use crate::generate::{self, Outcome};
use crate::paths::Paths;
use crate::store::Store;

pub struct Options {
    pub root: PathBuf,
    pub strict: bool,
}

pub enum CheckOutcome {
    Ok { id: StoreId },
    /// Intact but stale: sources would produce a different store.
    Stale { live: StoreId, computed: StoreId },
}

pub fn run(opts: &Options) -> io::Result<CheckOutcome> {
    let paths = Paths::resolve(&opts.root)?;
    let store = Store::new(&paths.dest_base);

    let id = store.check()?;

    if !opts.strict {
        return Ok(CheckOutcome::Ok { id });
    }

    let dry = generate::run(&generate::Options {
        root: opts.root.clone(),
        force: false,
        dry_run: true,
        keep: 1,
    })?;

    // would_swap from a force-free dry run already means the recomputed store
    // differs from live, so it alone decides staleness.
    match dry {
        Outcome::DryRun { id: computed, would_swap } if would_swap => {
            Ok(CheckOutcome::Stale { live: id, computed })
        }
        _ => Ok(CheckOutcome::Ok { id }),
    }
}
