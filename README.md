> **Archived.** SSINCL is closed as a standalone project and this repository is read-only. It is not deleted. Please read [ARCHIVED.md](ARCHIVED.md).

# ca-trust

Builds the system's TLS CA trust store. It runs `p11-kit trust extract` over the
installed CA certificates and updates `/var/lib/ca-trust/live` in one step, so a
program reading the store never sees a half-written file.

It does no certificate parsing of its own -- p11-kit does all of that.

Full design: [docs/DESIGN.md](docs/DESIGN.md).

## Build

    cargo build --release

The binary lands at `target/release/ca-trust`.

## Install

    make install

Honours `DESTDIR` and `PREFIX`, and installs the binary, `ca-trust(8)` and the
docs. Packaging builds from the git tag archive the forge serves, against the
distribution's own compiled crate packages, so a release carries nothing but
the tracked tree. `make dist` rolls that same tree locally and `make distcheck`
proves it builds standalone.

At runtime it needs p11-kit installed -- the `trust` command (`/usr/bin/trust`)
and the `p11-kit-trust.so` module. Nothing else.

## Usage

    ca-trust generate [--root DIR] [--force] [--dry-run] [--keep N]
    ca-trust check    [--root DIR] [--strict]

See `man ca-trust` for the full reference; what follows is the short version.

`generate` reads CA certificates from p11-kit-trust's own source directories:

    /usr/share/pki/ca-trust-source/anchors/     certs to trust (shipped)
    /usr/share/pki/ca-trust-source/blocklist/   certs to reject (shipped)
    /etc/pki/ca-trust/source/anchors/           certs you add
    /etc/pki/ca-trust/source/blocklist/         certs you reject

These are p11-kit's compiled-in defaults, so on a live root system p11-kit finds
them with no configuration at all. (How a distro populates them -- real files, or
symlinks from its own `ca-certs` package -- is up to the package.) `generate`
writes the result under `/var/lib/ca-trust/`. Run it after changing any of those
directories; running it twice with no changes does nothing. If no anchors are
found it fails loudly rather than publishing an empty store.

`generate` **must run as root** on a live system. To build a store for a staged
tree you own (e.g. an image), run it unprivileged with `--root`.

`check` exits non-zero if the store is missing or incomplete.

### Options

- `--root DIR` -- work under `DIR` instead of `/` (build a store for another
  filesystem, e.g. an image being assembled).
- `--force` -- rebuild and swap even when nothing changed.
- `--dry-run` -- report what would happen, write nothing.
- `--keep N` -- keep `N` old stores for rollback (default 1).
- `--strict` (check) -- also rebuild and fail if the result differs from what's
  live, i.e. the store is out of date.

## Output

    /var/lib/ca-trust/live/ca-roots.pem   one file with all trusted certs
    /var/lib/ca-trust/live/certs/         same certs, one per file (OpenSSL)
    /var/lib/ca-trust/live/openssl/       certs plus the reject list

`live` is a symlink to the current store. Programs read through it.

## Test

    cargo test                       # unit + integration tests
    cargo clippy -- -D warnings
    tests/fixtures/gen-fixtures.sh   # regenerate test certs (needs openssl)
    tests/repro-gate.sh              # two runs produce identical output

The integration tests need p11-kit's `trust` installed; they skip if it's
missing, and fail instead when `CA_TRUST_REQUIRE_TRUST` is set. Test certificates are throwaway self-signed certs -- never put real CA
certificates in this repo.

## License

GPL-3.0-or-later. See [COPYING](COPYING).
