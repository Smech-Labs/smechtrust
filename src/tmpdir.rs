//! Minimal RAII temp directory for the transient p11-kit module config.
//! Removed on drop; best-effort (a leaked temp dir is harmless, never fatal).

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new(prefix: &str) -> io::Result<TempDir> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}-{n}", std::process::id()));
        std::fs::create_dir(&path)?;
        Ok(TempDir { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = crate::store::remove_tree(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dir_exists_then_removed_on_drop() {
        let path = {
            let t = TempDir::new("ca-trust-tmpdir-test").unwrap();
            let p = t.path().to_path_buf();
            std::fs::write(p.join("f"), b"x").unwrap(); // also proves it's writable
            assert!(p.is_dir());
            p
        };
        assert!(!path.exists(), "temp dir must be removed when dropped");
    }
}
