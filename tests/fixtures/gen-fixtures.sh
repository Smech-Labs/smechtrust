#!/usr/bin/env bash
# Regenerate the toy CA fixtures used by the integration tests.
#
# These are throwaway self-signed roots built with openssl. NEVER vendor real
# Mozilla/CA anchors into the test repo. The generated certs are checked in so
# CI does not depend on openssl; run this only to refresh them.
#
# Layout matches the shipped/operator source tree (design doc ca-trust.md):
#   source/trusted/     -> trusted CA roots   (extracted as anchors)
#   source/distrusted/  -> distrusted certs   (extracted as reject entries)
# ca-trust bridges these to p11-kit's anchors/blocklist convention at runtime.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
src="$here/source"
rm -rf "$src"
mkdir -p "$src/trusted" "$src/distrusted"

gen() { # <out.crt> <CN>
    openssl req -x509 -newkey rsa:2048 -nodes -keyout /dev/null \
        -out "$1" -days 36500 -subj "/CN=$2" 2>/dev/null
}

gen "$src/trusted/toy-root-a.crt"    "ca-trust Toy Root A"
gen "$src/trusted/toy-root-b.crt"    "ca-trust Toy Root B"
gen "$src/distrusted/toy-bad.crt"    "ca-trust Toy Distrusted CA"

# A distinct extra anchor, NOT part of the default source set. The drift test
# adds it to a generated tree to prove `check --strict` notices new sources.
mkdir -p "$here/extra"
gen "$here/extra/toy-root-c.crt"    "ca-trust Toy Root C"

echo "Generated fixtures under $src"
find "$src" "$here/extra" -type f | sort
