//! Store layout and the security-critical atomic swap.
//!
//! Layout under `{dest_base}` (`/var/lib/ca-trust`):
//!   store-<id>/        content-addressed output (ca-roots.pem, certs/, openssl/)
//!   live -> store-<id> symlink consumers read through
//!   .stage-<uniq>/     transient staging dir, renamed into store-<id>
//!   live.tmp-<uniq>    transient symlink, renamed onto live
//!
//! Durability: fsync each output file, then the store dir, then the dest base.
//! Build the new `live` as a temp symlink, fsync the dest dir, then rename it
//! onto `live`. Rename over an existing symlink is atomic on POSIX, so readers
//! flip in one step and never see a torn store. Anything that fails before that
//! rename leaves the old `live` in place.

use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use rustix::fs::{Mode, OFlags};

use crate::digest::StoreId;

/// The three outputs every store must carry.
pub const OUTPUTS: &[&str] = &["ca-roots.pem", "certs", "openssl"];

const LIVE: &str = "live";
const STAGE_PREFIX: &str = ".stage-";
const LIVE_TMP_PREFIX: &str = "live.tmp-";

/// Staging dirs older than this are treated as crash leftovers and swept. Kept
/// well above any real run so a concurrent run's fresh stage is never removed.
const STALE_STAGE_AGE: Duration = Duration::from_secs(3600);

pub struct Store {
    dest_base: PathBuf,
}

pub enum Finalized {
    /// The store-<id> did not exist before; staging became it.
    Created,
    /// A store-<id> with identical content already existed; staging discarded.
    AlreadyPresent,
}

impl Store {
    pub fn new(dest_base: &Path) -> Store {
        Store {
            dest_base: dest_base.to_path_buf(),
        }
    }

    /// Create the dest base (if missing) and a fresh, empty staging dir.
    pub fn new_stage(&self) -> io::Result<PathBuf> {
        std::fs::create_dir_all(&self.dest_base)?;
        let stage = self.dest_base.join(format!("{STAGE_PREFIX}{}", uniq()));
        std::fs::create_dir(&stage)?;
        Ok(stage)
    }

    /// Remove staging dirs and temp `live` links left behind by crashed prior runs. Age-gated so a
    /// concurrent run's fresh stage is never touched.
    pub fn sweep_stale_stages(&self) -> io::Result<()> {
        let cutoff = SystemTime::now()
            .checked_sub(STALE_STAGE_AGE)
            .unwrap_or(SystemTime::UNIX_EPOCH);
        self.sweep_stages_before(cutoff)
    }

    fn sweep_stages_before(&self, cutoff: SystemTime) -> io::Result<()> {
        let rd = match std::fs::read_dir(&self.dest_base) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        for entry in rd {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !name.starts_with(STAGE_PREFIX) && !name.starts_with(LIVE_TMP_PREFIX) {
                continue;
            }
            sweep_entry(&entry.path(), cutoff)?;
        }
        Ok(())
    }

    /// fsync the staged outputs, then move staging into `store-<id>`. If that
    /// store already exists (identical content), discard staging instead.
    pub fn finalize(&self, stage: &Path, id: &StoreId) -> io::Result<Finalized> {
        let target = self.store_dir(id);

        if target.exists() {
            remove_tree(stage)?;
            return Ok(Finalized::AlreadyPresent);
        }

        normalize_modes(stage)?;
        fsync_tree(stage)?;
        fsync_dir(stage)?;
        let finalized = rename_stage(stage, &target)?;
        fsync_dir(&self.dest_base)?;

        Ok(finalized)
    }

    /// The symlink target is relative (`store-<id>`) so the store stays
    /// relocatable under `--root`.
    pub fn swap_live(&self, id: &StoreId) -> io::Result<()> {
        let dirfd = self.open_dir_fd()?;
        let tmp = format!("{LIVE_TMP_PREFIX}{}", uniq());
        let target = store_name(id);

        rustix::fs::symlinkat(target.as_str(), &dirfd, tmp.as_str())?;
        rustix::fs::fsync(&dirfd)?;
        rustix::fs::renameat(&dirfd, tmp.as_str(), &dirfd, LIVE)?;
        rustix::fs::fsync(&dirfd)?;
        Ok(())
    }

    /// Resolve the store-id `live` currently points at, if any.
    pub fn live_id(&self) -> io::Result<Option<StoreId>> {
        let link = self.dest_base.join(LIVE);
        match std::fs::read_link(&link) {
            Ok(target) => Ok(parse_store_name(&target)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// GC `store-*` dirs, retaining the `live` target plus the `keep` most
    /// recently modified others. Never removes what `live` points at.
    pub fn gc(&self, keep: usize) -> io::Result<Vec<PathBuf>> {
        let live = self.live_id()?;
        let mut others: Vec<(PathBuf, i64)> = Vec::new();

        for entry in std::fs::read_dir(&self.dest_base)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(id) = parse_store_name(Path::new(&name)) else {
                continue;
            };
            if Some(&id) == live.as_ref() {
                continue;
            }
            let mtime = entry.metadata()?.mtime();
            others.push((entry.path(), mtime));
        }

        others.sort_by_key(|(_, mtime)| std::cmp::Reverse(*mtime));
        let mut removed = Vec::new();
        for (path, _) in others.into_iter().skip(keep) {
            remove_tree(&path)?;
            removed.push(path);
        }
        Ok(removed)
    }

    /// Verify `live` resolves to an existing store carrying all three outputs,
    /// each present and non-empty. Returns the resolved store id on success.
    pub fn check(&self) -> io::Result<StoreId> {
        let id = self
            .live_id()?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "`live` symlink is missing"))?;
        let dir = self.store_dir(&id);
        if !dir.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("`live` points at {}, which is not a directory", dir.display()),
            ));
        }
        verify_complete(&dir)?;
        Ok(id)
    }

    fn store_dir(&self, id: &StoreId) -> PathBuf {
        self.dest_base.join(store_name(id))
    }

    fn open_dir_fd(&self) -> io::Result<rustix::fd::OwnedFd> {
        Ok(rustix::fs::open(
            &self.dest_base,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?)
    }
}

/// Verify a store tree carries all three outputs, each present and non-empty.
/// Used both to validate `live` and to gate a freshly built stage before it is
/// finalized: an empty extract (misfired redirect, or nothing to trust) must
/// never be published.
pub fn verify_complete(dir: &Path) -> io::Result<()> {
    for output in OUTPUTS {
        let p = dir.join(output);
        let meta = std::fs::metadata(&p).map_err(|_| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("store is missing output `{output}`"),
            )
        })?;
        let empty = if meta.is_dir() {
            std::fs::read_dir(&p)?.next().is_none()
        } else {
            meta.len() == 0
        };
        if empty {
            return Err(io::Error::other(format!("store output `{output}` is empty")));
        }
    }
    Ok(())
}

/// A concurrent run can rename or remove the entry under us; gone is swept.
fn sweep_entry(path: &Path, cutoff: SystemTime) -> io::Result<()> {
    let stale = match std::fs::symlink_metadata(path).and_then(|m| m.modified()) {
        Ok(t) => t < cutoff,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if !stale {
        return Ok(());
    }
    match remove_tree(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

/// A concurrent run with the same sources can publish `target` between our
/// existence check and the rename; its content is identical by construction.
fn rename_stage(stage: &Path, target: &Path) -> io::Result<Finalized> {
    match std::fs::rename(stage, target) {
        Ok(()) => Ok(Finalized::Created),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::DirectoryNotEmpty | io::ErrorKind::AlreadyExists
            ) =>
        {
            remove_tree(stage)?;
            Ok(Finalized::AlreadyPresent)
        }
        Err(e) => Err(e),
    }
}

fn store_name(id: &StoreId) -> String {
    format!("store-{id}")
}

fn parse_store_name(p: &Path) -> Option<StoreId> {
    p.file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_prefix("store-"))
        .map(|s| s.to_string())
}

/// fsync every regular file under `dir`. Symlinks are skipped; the following
/// dir fsync persists the link entries.
fn fsync_tree(dir: &Path) -> io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let meta = std::fs::symlink_metadata(entry.path())?;
        if meta.file_type().is_symlink() {
            continue;
        } else if meta.is_dir() {
            fsync_tree(&entry.path())?;
            fsync_dir(&entry.path())?;
        } else {
            fsync_file(&entry.path())?;
        }
    }
    Ok(())
}

/// Recursively remove `path`. `trust extract` creates its output directories
/// read-only (`dr-xr-xr-x`), so `std::fs::remove_dir_all` fails with EACCES on
/// the entries within; we restore the write bit on each dir before unlinking.
/// A missing `path` is not an error.
pub(crate) fn remove_tree(path: &Path) -> io::Result<()> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if !meta.is_dir() {
        // Regular file or symlink (never followed).
        return std::fs::remove_file(path);
    }
    // Need the write bit to unlink entries inside this dir.
    ensure_writable(path)?;
    for entry in std::fs::read_dir(path)? {
        remove_tree(&entry?.path())?;
    }
    std::fs::remove_dir(path)
}

fn ensure_writable(dir: &Path) -> io::Result<()> {
    let perm = std::fs::metadata(dir)?.permissions();
    if perm.mode() & 0o200 == 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(perm.mode() | 0o700))?;
    }
    Ok(())
}

/// Modes for the published store. `trust extract` leaves its output dirs
/// `dr-xr-xr-x` and its files `-r--r--r--`, and we used to publish those
/// verbatim.
const DIR_MODE: u32 = 0o755;
const FILE_MODE: u32 = 0o644;

/// Give the staged tree ordinary modes before it becomes a store.
///
/// A directory without the write bit cannot have its entries unlinked, so a
/// `dr-xr-xr-x` store defeats a plain `remove_dir_all` for anyone who later
/// removes a tree carrying it, and silently wherever that cleanup ignores its
/// error. Root never notices (`CAP_DAC_OVERRIDE` unlinks through it anyway),
/// which is why this only ever bites the unprivileged `--root` compose, where
/// the modes protect nothing: the whole tree already belongs to the composing
/// user. They are p11-kit's incidental output rather than a
/// property of the store, so normalize them instead of making every consumer
/// know to restore the write bit first.
///
/// Modes are not part of the store id (`digest` hashes path, content and
/// symlink target), so this changes no id and the repro gate is unaffected.
///
/// Symlinks are skipped, not followed: the store is full of `<hash>.0` links,
/// `chmod` has no symlink-preserving form here, and a dangling one would fail
/// with ENOENT and take the whole finalize down. Their targets are regular
/// files in this same tree, which the walk reaches directly.
fn normalize_modes(path: &Path) -> io::Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if !meta.is_dir() {
        return std::fs::set_permissions(path, std::fs::Permissions::from_mode(FILE_MODE));
    }
    for entry in std::fs::read_dir(path)? {
        normalize_modes(&entry?.path())?;
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(DIR_MODE))
}

fn fsync_file(path: &Path) -> io::Result<()> {
    let fd = rustix::fs::open(path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())?;
    rustix::fs::fsync(&fd)?;
    Ok(())
}

fn fsync_dir(path: &Path) -> io::Result<()> {
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    rustix::fs::fsync(&fd)?;
    Ok(())
}

/// Process-unique suffix for transient names. Content-addressed store dirs make
/// this irrelevant to output; it only needs to avoid collisions with concurrent
/// runs and crash leftovers.
fn uniq() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{}-{}", std::process::id(), nanos, n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "ca-trust-store-test-{}-{}",
            std::process::id(),
            name
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Build a minimal valid store dir under `base` for id, return its id.
    fn make_store(base: &Path, id: &str) -> StoreId {
        let dir = base.join(format!("store-{id}"));
        std::fs::create_dir_all(dir.join("certs")).unwrap();
        std::fs::create_dir_all(dir.join("openssl")).unwrap();
        std::fs::write(dir.join("ca-roots.pem"), b"PEM").unwrap();
        std::fs::write(dir.join("certs/a.0"), b"x").unwrap();
        std::fs::write(dir.join("openssl/a.0"), b"x").unwrap();
        id.to_string()
    }

    #[test]
    fn swap_over_existing_live_is_atomic_flip() {
        let base = scratch("swap");
        let store = Store::new(&base);
        let a = make_store(&base, "aaa");
        let b = make_store(&base, "bbb");

        store.swap_live(&a).unwrap();
        assert_eq!(store.live_id().unwrap().as_deref(), Some("aaa"));
        // Swap over the existing symlink.
        store.swap_live(&b).unwrap();
        assert_eq!(store.live_id().unwrap().as_deref(), Some("bbb"));
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn gc_keeps_live_and_n_recent() {
        let base = scratch("gc");
        let store = Store::new(&base);
        make_store(&base, "old");
        make_store(&base, "mid");
        let live = make_store(&base, "new");
        store.swap_live(&live).unwrap();

        // keep=1 besides live: live(new) stays, plus the 1 most-recent other.
        let removed = store.gc(1).unwrap();
        assert_eq!(removed.len(), 1, "exactly one old store should be GC'd");
        assert!(
            !removed[0].exists(),
            "the reported store must actually be gone: {:?}",
            removed[0]
        );
        assert!(base.join("store-new").exists(), "live target survives GC");
        // Exactly two store dirs remain on disk: live + the one kept.
        let remaining = std::fs::read_dir(&base)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with("store-")
            })
            .count();
        assert_eq!(remaining, 2, "live + keep=1 => two stores remain");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn sweep_removes_stale_stage_keeps_fresh() {
        let base = scratch("sweep");
        let store = Store::new(&base);
        std::fs::create_dir(base.join(".stage-orphan")).unwrap();

        // Cutoff in the future: the existing stage counts as stale and goes.
        store
            .sweep_stages_before(SystemTime::now() + Duration::from_secs(60))
            .unwrap();
        assert!(!base.join(".stage-orphan").exists());

        // Cutoff at the epoch: a fresh stage is newer, so it is kept.
        std::fs::create_dir(base.join(".stage-fresh")).unwrap();
        store.sweep_stages_before(SystemTime::UNIX_EPOCH).unwrap();
        assert!(base.join(".stage-fresh").exists());

        // A store dir is never mistaken for a stage.
        make_store(&base, "keep");
        store
            .sweep_stages_before(SystemTime::now() + Duration::from_secs(60))
            .unwrap();
        assert!(base.join("store-keep").exists());
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn sweep_removes_stale_live_tmp_link() {
        let base = scratch("sweep-live-tmp");
        let store = Store::new(&base);
        let a = make_store(&base, "aaa");
        store.swap_live(&a).unwrap();
        std::os::unix::fs::symlink("store-aaa", base.join("live.tmp-crashed")).unwrap();

        store
            .sweep_stages_before(SystemTime::now() + Duration::from_secs(60))
            .unwrap();
        assert!(std::fs::symlink_metadata(base.join("live.tmp-crashed")).is_err());
        assert_eq!(store.live_id().unwrap().as_deref(), Some("aaa"));
        assert!(base.join("store-aaa").exists());
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn sweep_entry_tolerates_an_entry_that_vanished() {
        let base = scratch("sweep-vanished");
        let future = SystemTime::now() + Duration::from_secs(60);
        assert!(sweep_entry(&base.join(".stage-gone"), future).is_ok());
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn rename_onto_a_concurrently_published_store_discards_the_stage() {
        let base = scratch("rename-race");
        make_store(&base, "eee");
        let stage = base.join(".stage-late");
        std::fs::create_dir(&stage).unwrap();
        std::fs::write(stage.join("ca-roots.pem"), b"PEM").unwrap();

        let got = rename_stage(&stage, &base.join("store-eee")).unwrap();
        assert!(matches!(got, Finalized::AlreadyPresent));
        assert!(!stage.exists(), "the losing stage must be removed");
        assert!(base.join("store-eee/certs/a.0").exists(), "the winner's store is untouched");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn remove_tree_on_missing_path_is_ok() {
        let base = scratch("rm-missing");
        // Removing a path that does not exist must succeed (used for cleanup of
        // staging/old stores that may already be gone).
        assert!(remove_tree(&base.join("does-not-exist")).is_ok());
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn check_fails_without_live() {
        let base = scratch("check-nolive");
        let store = Store::new(&base);
        assert!(store.check().is_err());
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn check_passes_on_complete_store() {
        let base = scratch("check-ok");
        let store = Store::new(&base);
        let id = make_store(&base, "ccc");
        store.swap_live(&id).unwrap();
        assert_eq!(store.check().unwrap(), "ccc");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn check_fails_on_empty_output() {
        let base = scratch("check-empty");
        let store = Store::new(&base);
        let dir = base.join("store-ddd");
        std::fs::create_dir_all(dir.join("certs")).unwrap();
        std::fs::create_dir_all(dir.join("openssl")).unwrap();
        std::fs::write(dir.join("ca-roots.pem"), b"").unwrap(); // empty!
        store.swap_live(&"ddd".to_string()).unwrap();
        assert!(store.check().is_err());
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// Regression. `trust extract` leaves its output dirs 0555, and a
    /// directory without the write bit cannot have its entries unlinked, so
    /// publishing those modes verbatim defeated a plain `remove_dir_all` for
    /// every consumer that later removed a tree carrying the store, and
    /// silently wherever the cleanup ignored its error. Found by an image
    /// compose leaking its whole staging tree.
    #[test]
    fn finalize_normalizes_the_read_only_modes_trust_extract_leaves() {
        if rustix::process::getuid().is_root() {
            // CAP_DAC_OVERRIDE unlinks through a mode-0555 directory, so the
            // vacuity guard below cannot hold and the bug is invisible from
            // here. That is the same reason this only bites an unprivileged
            // `--root` compose and never a live root run.
            return;
        }

        let base = scratch("finalize-modes");
        let store = Store::new(&base);

        // Prove the modes really do defeat the plain removal, on a throwaway
        // tree, so the assertion further down is not passing vacuously.
        let probe = base.join("probe");
        std::fs::create_dir_all(probe.join("openssl")).unwrap();
        std::fs::write(probe.join("openssl/f8fc53da.0"), b"a cert").unwrap();
        std::fs::set_permissions(probe.join("openssl"), std::fs::Permissions::from_mode(0o555)).unwrap();
        assert!(
            std::fs::remove_dir_all(&probe).is_err(),
            "0555 must defeat the plain removal, or this test asserts nothing"
        );

        let stage = store.new_stage().unwrap();
        std::fs::create_dir(stage.join("openssl")).unwrap();
        std::fs::write(stage.join("openssl/f8fc53da.0"), b"a cert").unwrap();
        std::fs::write(stage.join("ca-roots.pem"), b"PEM").unwrap();
        // Exactly as trust extract leaves them.
        std::fs::set_permissions(stage.join("openssl/f8fc53da.0"), std::fs::Permissions::from_mode(0o444))
            .unwrap();
        std::fs::set_permissions(stage.join("openssl"), std::fs::Permissions::from_mode(0o555)).unwrap();

        store.finalize(&stage, &"aaa".to_string()).unwrap();
        let published = base.join("store-aaa");

        let mode = |p: PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(published.clone()), 0o755);
        assert_eq!(mode(published.join("openssl")), 0o755);
        assert_eq!(mode(published.join("ca-roots.pem")), 0o644);
        assert_eq!(mode(published.join("openssl/f8fc53da.0")), 0o644);

        // The point of all of it: what we publish removes cleanly, with no
        // consumer-side walk restoring the write bit first.
        std::fs::remove_dir_all(&published).expect("published store removes cleanly");

        remove_tree(&base).unwrap(); // probe still carries its 0555 dir
    }

    /// The mode walk must not follow symlinks. The store is mostly `<hash>.0`
    /// links, and a dangling one would make `chmod` fail with ENOENT and take
    /// the whole finalize down.
    #[test]
    fn normalize_leaves_symlinks_alone() {
        let base = scratch("finalize-symlink");
        let store = Store::new(&base);
        let stage = store.new_stage().unwrap();
        std::fs::write(stage.join("ca-roots.pem"), b"PEM").unwrap();
        std::os::unix::fs::symlink("nowhere.pem", stage.join("dangling.0")).unwrap();

        store.finalize(&stage, &"bbb".to_string()).unwrap();

        let link = base.join("store-bbb/dangling.0");
        assert!(
            std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink(),
            "the symlink must survive finalize untouched"
        );
        std::fs::remove_dir_all(&base).unwrap();
    }
}
