//! Run the three `trust extract` invocations into a staging dir. We exec
//! `/usr/bin/trust` rather than linking libp11-kit, so p11-kit stays the trust
//! authority and this binary stays small.
//!
//! How p11-kit is pointed at our sources depends on privilege (see [`Redirect`],
//! decided in `generate`). The trust output is always written by the current
//! process's uid -- root never drops privileges -- so the trust bytes stay
//! root-owned end to end on a live system.

use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// How to make p11-kit-trust read our source dirs instead of its compiled
/// defaults.
pub enum Redirect {
    /// Live root system: p11-kit's stock system config already scans the
    /// default source dirs. Nothing to do.
    SystemDefault,
    /// Root, `--root`: bind each `(staged source, host default)` dir in a
    /// private mount namespace so stock p11-kit reads the staged tree.
    Namespace(Vec<(PathBuf, PathBuf)>),
    /// Unprivileged: p11-kit honours user config; point `XDG_CONFIG_HOME` here.
    UserConfig(PathBuf),
}

struct Extraction {
    output: &'static str,
    args: &'static [&'static str],
}

const EXTRACTIONS: &[Extraction] = &[
    Extraction {
        output: "ca-roots.pem",
        args: &[
            "--filter=ca-anchors",
            "--purpose=server-auth",
            "--format=pem-bundle",
        ],
    },
    Extraction {
        output: "certs",
        args: &[
            "--filter=ca-anchors",
            "--purpose=server-auth",
            "--format=pem-directory-hash",
        ],
    },
    Extraction {
        // `--filter=trust-policy` folds blocklist in as real reject entries.
        output: "openssl",
        args: &["--filter=trust-policy", "--format=openssl-directory"],
    },
];

/// `stage` must already exist and be empty.
pub fn run_all(stage: &Path, redirect: &Redirect) -> io::Result<()> {
    let trust = trust_bin();
    for e in EXTRACTIONS {
        run_one(&trust, e, stage, redirect)?;
    }
    Ok(())
}

fn run_one(trust: &str, e: &Extraction, stage: &Path, redirect: &Redirect) -> io::Result<()> {
    let dest = stage.join(e.output);

    let mut cmd = Command::new(trust);
    cmd.arg("extract");
    cmd.args(e.args);
    cmd.arg(&dest);

    // Clean env: PATH stays for the module's libs; SOURCE_DATE_EPOCH passes
    // through for reproducibility. XDG_CONFIG_HOME is set only for the
    // unprivileged redirect, below.
    cmd.env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    cmd.env("LC_ALL", "C");
    if let Some(epoch) = std::env::var_os("SOURCE_DATE_EPOCH") {
        cmd.env("SOURCE_DATE_EPOCH", epoch);
    }

    match redirect {
        Redirect::SystemDefault => {}
        Redirect::UserConfig(home) => {
            cmd.env("XDG_CONFIG_HOME", home);
        }
        Redirect::Namespace(binds) => {
            set_namespace_binds(&mut cmd, binds)?;
        }
    }

    let status = cmd.status().map_err(|e_io| {
        io::Error::new(
            e_io.kind(),
            format!("failed to exec `{trust} extract`: {e_io}"),
        )
    })?;

    if !status.success() {
        return Err(io::Error::other(format!(
            "`trust extract {}` failed: {status}",
            e.args.join(" ")
        )));
    }
    Ok(())
}

/// Arrange for the child to unshare a private mount namespace and bind the
/// staged source dirs over the host defaults before `exec`. The binds are
/// confined to the child: nothing leaks to the host, and no global config is
/// written.
fn set_namespace_binds(cmd: &mut Command, binds: &[(PathBuf, PathBuf)]) -> io::Result<()> {
    // Pre-build C strings before the fork so the pre_exec hook allocates
    // nothing (it runs post-fork, where allocation is unsafe).
    let mut pairs: Vec<(CString, CString)> = Vec::with_capacity(binds.len());
    for (src, dst) in binds {
        pairs.push((cstr(src)?, cstr(dst)?));
    }

    // SAFETY: the closure runs in the forked child before exec. It is
    // async-signal-safe: only pre-allocated C strings and rustix syscall
    // wrappers (no allocation, no locks), and the child is single-threaded.
    unsafe {
        cmd.pre_exec(move || {
            use rustix::mount::{mount_bind, mount_change, MountPropagationFlags};
            use rustix::thread::{unshare_unsafe, UnshareFlags};

            // SAFETY: single-threaded forked child, before exec.
            unshare_unsafe(UnshareFlags::NEWNS)?;
            // Detach our mount tree so binds don't propagate back to the host.
            mount_change(
                c"/",
                MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
            )?;
            for (src, dst) in &pairs {
                mount_bind(src.as_c_str(), dst.as_c_str())?;
            }
            Ok(())
        });
    }
    Ok(())
}

fn cstr(p: &Path) -> io::Result<CString> {
    CString::new(p.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path contains an interior NUL: {}", p.display()),
        )
    })
}

/// Resolve the `trust` binary. `$CA_TRUST_TRUST_BIN` overrides (test hook);
/// otherwise rely on `PATH` (the p11-kit package installs `/usr/bin/trust`).
fn trust_bin() -> String {
    std::env::var("CA_TRUST_TRUST_BIN").unwrap_or_else(|_| "trust".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn cstr_rejects_an_interior_nul() {
        let err = cstr(Path::new(OsStr::from_bytes(b"/a\0b"))).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(cstr(Path::new("/a/b")).unwrap().as_bytes(), b"/a/b");
    }
}
