#!/bin/sh
# Copies the published examples of the standard, its test vectors, into the
# test data of the Go package. Run it when the examples change.
#   sh scripts/vectors.sh [path of the standard's repository]
set -e
src="${1:-../algeria-open-standard}/formats/hr/examples"
dst="$(dirname "$0")/../internal/aos/testdata"
mkdir -p "$dst/keys"
cp "$src"/*.hr "$src/trust.json" "$src/test-directory-log.json" "$dst/"
cp "$src"/keys/*.test-key.json "$dst/keys/"
echo "vectors copied from $src"
