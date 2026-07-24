#!/usr/bin/env bash
# Regenerate the toy CA fixtures used by the integration tests.
#
# These are throwaway self-signed roots built with openssl. NEVER vendor real
# Mozilla/CA anchors into the test repo. The generated certs are checked in so
# CI does not depend on openssl; run this only to refresh them.
#
# The fixtures are the raw cert bag. The tests' make_root() lays them into
# p11-kit-trust's native anchors/blocklist layout at its default source path,
# simulating what the distro package does:
#   source/trusted/     -> .../ca-trust-source/anchors/    (trust anchors)
#   source/distrusted/  -> .../ca-trust-source/blocklist/  (reject entries)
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
