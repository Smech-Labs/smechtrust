#!/usr/bin/env bash
# Reproducibility gate: two independent `generate` runs over the same fixtures,
# under a pinned SOURCE_DATE_EPOCH, must produce a byte-identical store tree.
# This is the same gate required when the generator output is prebaked into an
# immutable image.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/.." && pwd)"
src="$here/fixtures/source"
bin="${CA_TRUST_BIN:-$repo/target/release/ca-trust}"

if [[ ! -x "$bin" ]]; then
    echo "building release binary..."
    ( cd "$repo" && cargo build --release )
fi

export SOURCE_DATE_EPOCH=1700000000

work="$(mktemp -d)"
trap 'chmod -R u+w "$work" 2>/dev/null || true; rm -rf "$work"' EXIT

make_root() { # <root>
    mkdir -p "$1/usr/share/pki/ca-trust-source"
    cp -r "$src/trusted"    "$1/usr/share/pki/ca-trust-source/anchors"
    cp -r "$src/distrusted" "$1/usr/share/pki/ca-trust-source/blocklist"
}

make_root "$work/a"
make_root "$work/b"

"$bin" generate --root "$work/a" >/dev/null
"$bin" generate --root "$work/b" >/dev/null

id_a="$(readlink "$work/a/var/lib/ca-trust/live")"
id_b="$(readlink "$work/b/var/lib/ca-trust/live")"

echo "run A: $id_a"
echo "run B: $id_b"

if [[ "$id_a" != "$id_b" ]]; then
    echo "REPRO GATE FAILED: store ids differ" >&2
    exit 1
fi

# Belt and suspenders: diff the actual trees (content + symlink targets).
store_a="$work/a/var/lib/ca-trust/$id_a"
store_b="$work/b/var/lib/ca-trust/$id_b"
if ! diff -r --no-dereference "$store_a" "$store_b" >/dev/null; then
    echo "REPRO GATE FAILED: store trees differ despite equal ids" >&2
    exit 1
fi

echo "REPRO GATE PASSED: byte-identical store across independent runs"
