---
title: CA-TRUST
section: 8
date: 2026-08-08
footer: ca-trust
header: System Administration
---

# NAME

ca-trust - build the system TLS CA trust store

# SYNOPSIS

`ca-trust generate` \[`--root` *DIR*] \[`--force`] \[`--dry-run`] \[`--keep` *N*]

`ca-trust check` \[`--root` *DIR*] \[`--strict`]

`ca-trust` \[`-h` | `--help`] \[`-V` | `--version`]

# DESCRIPTION

`ca-trust` builds the trust store that TLS clients read, and publishes it in
one step. It does no certificate parsing of its own: p11-kit is the trust
authority, and `ca-trust` execs trust(1) to do the extraction. What it owns is
the part p11-kit does not -- deciding when the store needs rebuilding, and
swapping it into place so that nothing ever reads a half-written store.

Output is content-addressed. Each build lands in
*/var/lib/ca-trust/store-\<id\>/*, where *\<id\>* is a digest of the tree, and
the *live* symlink is repointed onto it with a rename, which POSIX makes
atomic. Readers therefore flip from the old store to the new one in a single
step. Every failure path before that rename leaves the previous *live*
untouched, so a broken run is a no-op rather than a broken trust store.

Because the id is the content, a rebuild that produces the same bytes is
recognised as such: `generate` reports `unchanged` and does not move *live*.

An empty or incomplete result is refused rather than published. That is the
signature of a misfired source redirect, and it is not something `--force` can
push through.

# COMMANDS

`generate`
:   Extract anchors via p11-kit and atomically repoint *live*. Run it after
    changing anything under the source directories listed in **FILES**; running
    it again with nothing changed does nothing.

    On a live system this **must run as root**, and it never drops privileges, so
    the trust bytes stay root-owned end to end. Running unprivileged without
    `--root` is refused. To build a store for a tree you own -- an image being
    composed, say -- run it unprivileged with `--root`. As root, `--root` is
    refused too: install into the tree with `pkg install --root`, whose trigger
    builds the store inside it.

    Concurrent runs serialize on a flock(2) of */var/lib/ca-trust* itself (no
    lock file): a second `generate` waits until the first finishes.
    `--dry-run` takes no lock.

`check`
:   Verify that *live* resolves to a complete store, and print the id it resolves
    to. Never writes anything. With `--strict` it also recomputes the store from
    the current sources and fails if *live* is out of date.

# OPTIONS

`--root` *DIR*
:   Treat *DIR* as `/` for both sources and destination, instead of the running
    system. Unprivileged only: `ca-trust` writes a transient p11-kit user
    configuration naming the relocated sources, so stock p11-kit needs no
    configuration of its own. p11-kit ignores user configuration as root, so
    root with `--root` is refused rather than reading the host's anchors.

`--force`
:   (generate) Repoint *live* even when the freshly built store is identical to
    the one already live. It does not relax the completeness check.

`--dry-run`
:   (generate) Compute the store id, report whether a real run would swap, and
    write nothing.

`--keep` *N*
:   (generate) Retain *N* previous store directories for rollback, newest first;
    the live store is always kept and does not count against *N*. Default `1`.

`--strict`
:   (check) Also recompute the store from the current sources and fail if it
    differs from what is live -- that is, if the store is stale.

`-h`, `--help`
:   Print usage and exit.

`-V`, `--version`
:   Print the program name and version and exit. Accepted before or after a
    subcommand.

# EXIT STATUS

`0`
:   Success. For `check`: *live* exists and is complete, and with `--strict` also
    up to date.

`1`
:   Failure; the reason is printed to standard error. For `check` this covers a
    missing, dangling or incomplete *live* as well as a `--strict` run finding
    the store stale.

# FILES

*/usr/share/pki/ca-trust-source/anchors/*
:   Certificates to trust, shipped by the distribution.

*/usr/share/pki/ca-trust-source/blocklist/*
:   Certificates to reject, shipped by the distribution.

*/etc/pki/ca-trust/source/anchors/*
:   Certificates the administrator adds.

*/etc/pki/ca-trust/source/blocklist/*
:   Certificates the administrator rejects.

    These four are p11-kit-trust's own compiled-in source directories, operator
    before vendor, so on a live root system p11-kit finds them with no
    configuration at all. Whether a distribution populates them with real files
    or with symlinks out of its own CA package is that package's business, not
    this tool's.

*/var/lib/ca-trust/store-\<id\>/*
:   A built store, named for the digest of its own contents.

*/var/lib/ca-trust/live*
:   Symlink to the current store. Programs read through this.

*/var/lib/ca-trust/live/ca-roots.pem*
:   Every trusted anchor in one PEM bundle.

*/var/lib/ca-trust/live/certs/*
:   The same anchors one per file, hashed-directory style.

*/var/lib/ca-trust/live/openssl/*
:   Anchors plus the reject list, in OpenSSL's directory format.

# ENVIRONMENT

`CA_TRUST_SOURCE_DIRS`
:   Colon-separated list of absolute source directories, replacing the
    compiled-in defaults above. For a p11-kit built with different defaults, and
    for testing. A relative entry is an error.

`CA_TRUST_TRUST_BIN`
:   The p11-kit `trust` executable to run. Defaults to `/usr/bin/trust`;
    `PATH` is not searched.

`CA_TRUST_MODULE`
:   Path to the `p11-kit-trust.so` module, for the unprivileged `--root` path
    where a p11-kit user configuration is written.

These overrides are trusted like the rest of the caller's environment: a
caller who sets them for root is already root. Package triggers run ca-trust
with a fixed environment, so a trigger never carries them.

`SOURCE_DATE_EPOCH`
:   Passed through to trust(1) for reproducible output. The extraction otherwise
    runs with a cleared environment.

# EXAMPLES

Rebuild the system store after adding a certificate:

```
cp mycorp-root.crt /etc/pki/ca-trust/source/anchors/
ca-trust generate
```

Ask whether the store is up to date, without touching it:

```
ca-trust check --strict
```

See what a rebuild would do:

```
ca-trust generate --dry-run
```

Build a store for an image being composed, unprivileged:

```
ca-trust generate --root image/
```

Keep more history to roll back through:

```
ca-trust generate --keep 5
```

# NOTES

`ca-trust` needs p11-kit at run time: the trust(1) command and the
`p11-kit-trust.so` module. Nothing else.

# SEE ALSO

trust(1), p11-kit(8), update-ca-trust(8), openssl(1)

# AUTHOR

Auke Kok \<sofar@foo-projects.org\>
