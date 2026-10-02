# ca-trust -- design

Builds the system TLS CA trust store and publishes it in one step. Written
after the fact, for a tool that has been shipping since 1.0.0: it records the
decisions the code already embodies rather than proposing new ones.

## 1. Problem

Every TLS client on the machine reads a trust store -- a PEM bundle, a hashed
certificate directory, an OpenSSL directory -- built from the CA certificates
the distribution and the operator installed. Two things make that harder than
regenerating a file:

- **A reader must never see a half-written store.** The store is consulted by
  anything that opens a TLS connection, at any moment, including while it is
  being rebuilt. A partial bundle is not a broken build; it is a machine that
  silently distrusts most of the internet, or trusts less than it should.
- **A rebuild that changes nothing must change nothing.** Trust stores get
  regenerated on every package transaction that touches a CA. If each run
  publishes new bytes, every consumer's cache invalidates and every image
  rebuild produces a different layer for no reason.

## 2. Non-goal: this program does no certificate parsing

p11-kit is the trust authority. `ca-trust` execs `/usr/bin/trust` and never
links libp11-kit, never parses a certificate, and never makes a trust
decision. What it owns is the part p11-kit does not: deciding when the store
needs rebuilding, and swapping the result into place safely.

That boundary is what keeps the dependency list at three crates -- `sha2`,
`rustix`, `lexopt`. No async runtime, no clap, no TLS crate. Each dependency
of a program in the trust path is signature surface, and this one emits no
crypto of its own.

## 3. Content addressing is the idempotency key

Each build lands in `/var/lib/ca-trust/store-<id>/`, where `<id>` is a sha256
over the tree's entries sorted by path -- sorted so the id does not depend on
`readdir` order. Symlinks (the `<hash>.0` entries in a hashed directory) are
hashed by their target string rather than followed: following would double
count the target file and would miss a retargeting entirely.

Because the id is the content, a rebuild producing the same bytes is
recognised as such. `generate` reports `unchanged` and does not move `live`.
The same property is the reproducibility check -- two independent runs over
the same sources must produce the same id, which `tests/repro-gate.sh`
asserts under a pinned `SOURCE_DATE_EPOCH`.

## 4. The atomic swap

Layout under `/var/lib/ca-trust`:

```
store-<id>/          content-addressed output (ca-roots.pem, certs/, openssl/)
live -> store-<id>   the symlink consumers read through
.stage-<uniq>/       transient staging dir, renamed into store-<id>
live.tmp-<uniq>      transient symlink, renamed onto live
```

The publish sequence is: fsync each output file, then the store directory,
then the destination base; build the new `live` as a temp symlink; fsync the
destination directory; `rename` the temp symlink onto `live`. Rename over an
existing symlink is atomic on POSIX, so readers flip from the old store to the
new one in a single step.

**Every failure path before that rename leaves the previous `live`
untouched.** A broken run is a no-op, not a broken trust store. This is the
same rustix-direct pattern the sibling projects use for atomic file writes,
and for the same reason: `tempfile`'s `persist` does not fsync.

Staging directories older than an hour are treated as crash leftovers and
swept. The threshold sits well above any real run so a concurrent run's fresh
stage is never removed.

A non-dry `generate` serializes on an exclusive `flock` of the store directory
itself, held from the sweep through the swap and gc, so a second run waits for
the first; there is no lock file. Without it an earlier-started run could swap
last and publish an older trust set, and with `--keep 0` one run's gc could
delete the other's finalized store before it swapped. Dry runs take no lock.

### Store permissions

`trust extract` writes its output directories `dr-xr-xr-x` and its files
`-r--r--r--`, and those modes used to reach the published store verbatim. A
directory without the write bit cannot have its entries unlinked, so any
consumer removing a tree that carried the store hit `EACCES` partway through
a plain `remove_dir_all`. Root never sees it, because `CAP_DAC_OVERRIDE`
unlinks through a mode-0555 directory regardless, so it surfaced only on the
unprivileged `--root` path, which is exactly the image-compose path, and there
the modes protected nothing: the whole staged tree already belongs to the
composing user.

`finalize` therefore normalizes the staged tree to `0755`/`0644` before the
fsync, so what gets published is ordinary and no consumer needs to know to
restore a write bit first. Symlinks are skipped rather than followed: the
store is mostly `<hash>.0` links, and a dangling one would fail the `chmod`
with `ENOENT`. Modes are not part of the store id, which covers path, content
and symlink target only, so this changed no id and the reproducibility gate is
unaffected.

## 5. Three extractions, one store

`trust extract` is invoked three times into the staging directory:

| output | filter | format |
| --- | --- | --- |
| `ca-roots.pem` | `ca-anchors`, `--purpose=server-auth` | `pem-bundle` |
| `certs` | `ca-anchors`, `--purpose=server-auth` | `pem-directory-hash` |
| `openssl` | `trust-policy` | `openssl-directory` |

The third uses `trust-policy` rather than `ca-anchors` deliberately: it folds
the blocklist in as real reject entries, which the anchor-only filters cannot
express.

Each invocation runs with a cleared environment. `PATH` stays, because the
p11-kit module needs to find its libraries; `LC_ALL=C` pins formatting;
`SOURCE_DATE_EPOCH` passes through for reproducibility. Nothing else does.

## 6. Redirecting p11-kit, by privilege

`--root DIR` builds a store for a tree that is not `/` -- an image being
composed, or a staging tree under test. p11-kit has compiled-in source
directories, so pointing it at relocated sources is the interesting part, and
the right mechanism depends on who is running:

| privilege | root | mechanism |
| --- | --- | --- |
| root | `/` (live) | none needed; stock p11-kit scans the default dirs |
| root | `--root DIR` | **refused** -- see below |
| non-root | `--root DIR` | transient user config naming the staged dirs |
| non-root | `/` (live) | **refused** -- a user cannot build the live store |

The non-root path exists because an image composer runs unprivileged (urlinux
composes in a user namespace). It writes a `p11-kit-trust.module` whose
`paths=` names the staged directories, and points p11-kit at it with
`XDG_CONFIG_HOME`.

**That path is never taken as root**, and the distinction is security-critical
rather than cosmetic: p11-kit ignores user configuration when the process runs
as root, so a root run steered through user config would silently fall back to
the system default and extract the host's anchors into what the caller asked
to be a staged tree. This was a real defect, fixed in 1.2.0.

Root with `--root` is refused for the same reason in another form. Earlier
releases bound the staged source dirs over the host defaults in a private
mount namespace, but the shipped `anchors -> ../../ca-certs/trusted` links
then resolved against the host's `/usr`, so the store was built from the
host's certificates. Nothing in the pipeline used that mode: a package
transaction or a composition runs the trigger with the target tree presented
as `/`, where the root-live row applies and the links resolve inside it.

Root never drops privileges anywhere in the program, so the trust bytes stay
root-owned end to end on a live system.

## 7. An incomplete store is refused, not published

Before anything is finalized, the staging directory must carry all three
outputs, each present and non-empty. An empty extract is the signature of a
misfired source redirect -- or of a machine with nothing to trust -- and
publishing it would be indistinguishable from a successful build that
distrusts everything.

`--force` does not override this. `--force` means "rebuild and swap even if
the id already matches `live`"; it does not mean "publish whatever came out".

## 8. Retention

`--keep N` (default 1) retains the `live` target plus the N most recently
modified other stores, and removes the rest. What `live` points at is never
removed regardless of N, so the GC cannot strand the running system.

Keeping old stores is what makes rollback a symlink swap rather than a
rebuild.

## 9. `check`, and `--strict`

`check` verifies that `live` resolves to a store carrying all three outputs,
each non-empty, and never touches `live`. `--strict` additionally recomputes
what the current sources would produce and fails if the result differs -- that
is, if the store is stale relative to the certificates now installed.

The split matters for how it gets used: plain `check` is a health assertion
safe to run anywhere, `--strict` is a drift detector that costs a full
extraction.

## 10. Open questions

- Nothing verifies the *sources* -- whatever is in the anchor directories is
  trusted to be what the packages put there. That is the package manager's
  integrity umbrella, and this tool inherits it rather than adding its own.
- The hourly stale-stage threshold is a guess that has never been observed to
  matter. It is only wrong if an extraction legitimately runs longer than an
  hour, which would itself be a bug.
- There is no reporting hook. A caller that wants to know a swap happened has
  to read stdout or compare the `live` target itself.
