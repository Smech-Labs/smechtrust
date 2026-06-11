//! Run the three `trust extract` invocations into a staging dir. We exec
//! `/usr/bin/trust` rather than linking libp11-kit, so p11-kit stays the trust
//! authority and this binary stays small.

use std::io;
use std::path::Path;
use std::process::Command;

use crate::p11config::Sources;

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
pub fn run_all(stage: &Path, sources: &Sources) -> io::Result<()> {
    let trust = trust_bin();
    for e in EXTRACTIONS {
        run_one(&trust, e, stage, sources)?;
    }
    Ok(())
}

fn run_one(trust: &str, e: &Extraction, stage: &Path, sources: &Sources) -> io::Result<()> {
    let dest = stage.join(e.output);

    let mut cmd = Command::new(trust);
    cmd.arg("extract");
    cmd.args(e.args);
    cmd.arg(&dest);

    // XDG_CONFIG_HOME points p11-kit at our transient config; PATH stays for
    // the module's libs; SOURCE_DATE_EPOCH passes through for reproducibility.
    cmd.env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    cmd.env("XDG_CONFIG_HOME", sources.config_home());
    cmd.env("LC_ALL", "C");
    if let Some(epoch) = std::env::var_os("SOURCE_DATE_EPOCH") {
        cmd.env("SOURCE_DATE_EPOCH", epoch);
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

/// Resolve the `trust` binary. `$CA_TRUST_TRUST_BIN` overrides (test hook);
/// otherwise rely on `PATH` (the p11-kit package installs `/usr/bin/trust`).
fn trust_bin() -> String {
    std::env::var("CA_TRUST_TRUST_BIN").unwrap_or_else(|_| "trust".to_string())
}
