//! Exec `trust extract` rather than link libp11-kit, so p11-kit stays the trust authority.

use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

/// How to make p11-kit-trust read our source dirs instead of its compiled
/// defaults.
pub enum Redirect {
    /// Live root system: p11-kit's stock system config already scans the
    /// default source dirs. Nothing to do.
    SystemDefault,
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

/// `$CA_TRUST_TRUST_BIN`, else p11-kit's `/usr/bin/trust`; never a `PATH` lookup.
fn trust_bin() -> String {
    std::env::var("CA_TRUST_TRUST_BIN").unwrap_or_else(|_| "/usr/bin/trust".to_string())
}
