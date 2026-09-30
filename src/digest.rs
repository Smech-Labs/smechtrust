//! Content-address a store tree: `sha256` over its entries, sorted by path so
//! the id is independent of `readdir` order. Same sources give the same id,
//! which is both the idempotency key and the reproducibility check.
//!
//! Symlinks (the `<hash>.0` entries) are hashed by their target string, not
//! followed: following would double count the target file and miss a
//! retargeting.

use std::fmt::Write;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// A lowercase hex sha256, used as `store-<id>`.
pub type StoreId = String;

pub fn tree_id(dir: &Path) -> io::Result<StoreId> {
    let mut entries = Vec::new();
    collect(dir, dir, &mut entries)?;
    entries.sort_by(|a, b| a.rel.as_os_str().as_bytes().cmp(b.rel.as_os_str().as_bytes()));

    let mut hasher = Sha256::new();
    for e in &entries {
        // Length-prefix each field so a path/payload boundary can't shift to
        // forge a collision. The tag separates files from symlinks.
        hasher.update(e.tag());
        write_field(&mut hasher, e.rel.as_os_str().as_bytes());
        write_field(&mut hasher, &e.payload);
    }
    Ok(hex(&hasher.finalize()))
}

struct Entry {
    rel: PathBuf,
    payload: Vec<u8>,
    is_symlink: bool,
}

impl Entry {
    fn tag(&self) -> &'static [u8] {
        if self.is_symlink {
            b"L"
        } else {
            b"F"
        }
    }
}

fn collect(base: &Path, dir: &Path, out: &mut Vec<Entry>) -> io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let ft = entry.file_type()?;
        let rel = path
            .strip_prefix(base)
            .expect("walked path is under base")
            .to_path_buf();

        if ft.is_symlink() {
            let target = std::fs::read_link(&path)?;
            out.push(Entry {
                rel,
                payload: target.as_os_str().as_bytes().to_vec(),
                is_symlink: true,
            });
        } else if ft.is_dir() {
            // Dirs contribute only through their contents; an empty dir does
            // not affect the id.
            collect(base, &path, out)?;
        } else {
            out.push(Entry {
                rel,
                payload: std::fs::read(&path)?,
                is_symlink: false,
            });
        }
    }
    Ok(())
}

fn write_field(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ca-trust-digest-test-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn hex_is_lowercase_and_zero_padded() {
        assert_eq!(hex(&[0x00, 0x0f, 0xa0, 0xff]), "000fa0ff");
    }

    #[test]
    fn odd_file_names_hash_stably_and_distinctly() {
        use std::ffi::OsStr;
        let names: &[&[u8]] = &[b"a\nb", b"a b", b"\xff\xfe", b"a:b,c", b"a\\b"];
        let mut ids = Vec::new();
        for (i, name) in names.iter().enumerate() {
            let d = scratch(&format!("odd-{i}"));
            std::fs::write(d.join(OsStr::from_bytes(name)), b"same").unwrap();
            let id = tree_id(&d).unwrap();
            assert_eq!(id, tree_id(&d).unwrap());
            ids.push(id);
            std::fs::remove_dir_all(&d).unwrap();
        }
        let mut uniq = ids.clone();
        uniq.sort();
        uniq.dedup();
        assert_eq!(uniq.len(), ids.len(), "distinct names must give distinct ids: {ids:?}");
    }

    #[test]
    fn path_payload_boundary_cannot_shift() {
        let a = scratch("shift-a");
        let b = scratch("shift-b");
        std::fs::write(a.join("ab"), b"c").unwrap();
        std::fs::write(b.join("a"), b"bc").unwrap();
        assert_ne!(tree_id(&a).unwrap(), tree_id(&b).unwrap());
        std::fs::remove_dir_all(&a).unwrap();
        std::fs::remove_dir_all(&b).unwrap();
    }

    #[test]
    fn stable_regardless_of_creation_order() {
        let a = scratch("order-a");
        let b = scratch("order-b");
        std::fs::write(a.join("z.pem"), b"zzz").unwrap();
        std::fs::write(a.join("a.pem"), b"aaa").unwrap();
        // Same content, different creation order.
        std::fs::write(b.join("a.pem"), b"aaa").unwrap();
        std::fs::write(b.join("z.pem"), b"zzz").unwrap();
        assert_eq!(tree_id(&a).unwrap(), tree_id(&b).unwrap());
        std::fs::remove_dir_all(&a).unwrap();
        std::fs::remove_dir_all(&b).unwrap();
    }

    #[test]
    fn content_change_changes_id() {
        let a = scratch("content-a");
        let b = scratch("content-b");
        std::fs::write(a.join("x.pem"), b"one").unwrap();
        std::fs::write(b.join("x.pem"), b"two").unwrap();
        assert_ne!(tree_id(&a).unwrap(), tree_id(&b).unwrap());
        std::fs::remove_dir_all(&a).unwrap();
        std::fs::remove_dir_all(&b).unwrap();
    }

    #[test]
    fn file_and_symlink_with_same_bytes_differ() {
        // A regular file named `x` containing "target" must not hash the same
        // as a symlink named `x` pointing at "target". The type tag separates
        // them.
        let a = scratch("typed-file");
        let b = scratch("typed-link");
        std::fs::write(a.join("x"), b"target").unwrap();
        symlink("target", b.join("x")).unwrap();
        assert_ne!(tree_id(&a).unwrap(), tree_id(&b).unwrap());
        std::fs::remove_dir_all(&a).unwrap();
        std::fs::remove_dir_all(&b).unwrap();
    }

    #[test]
    fn symlink_target_is_part_of_id() {
        let a = scratch("link-a");
        let b = scratch("link-b");
        std::fs::write(a.join("real.pem"), b"data").unwrap();
        symlink("real.pem", a.join("h.0")).unwrap();
        std::fs::write(b.join("real.pem"), b"data").unwrap();
        symlink("other.pem", b.join("h.0")).unwrap();
        assert_ne!(tree_id(&a).unwrap(), tree_id(&b).unwrap());
        std::fs::remove_dir_all(&a).unwrap();
        std::fs::remove_dir_all(&b).unwrap();
    }
}
