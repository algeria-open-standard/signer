#!/bin/sh
# Copies from the repository of the standard what the Go package is held to:
# the published examples of every format with their expected verdicts
# (vectors.json), and the vocabularies of .hr whose codes this reader checks.
# Run it when the examples or the vocabularies change.
#   sh scripts/vectors.sh [path of the standard's repository]
set -e
std="${1:-../algeria-open-standard}"
dst="$(dirname "$0")/../internal/aos"

# .hr: the format this reader checks in full
src="$std/formats/hr/examples"
mkdir -p "$dst/testdata/keys"
rm -f "$dst"/testdata/*.hr
cp "$src"/*.hr "$src/trust.json" "$src/test-directory-log.json" "$src/vectors.json" "$dst/testdata/"
cp "$src"/keys/*.test-key.json "$dst/testdata/keys/"

# the other formats: their container, seals and times are verified, not their content
for format in firm books invoice; do
  src="$std/formats/$format/examples"
  mkdir -p "$dst/testdata/$format"
  rm -f "$dst/testdata/$format"/*
  cp "$src"/*."$format" "$src/trust.json" "$src/vectors.json" "$dst/testdata/$format/"
done

# the vocabularies of .hr that may grow: a code they do not hold is said, never refused
cp "$std/formats/hr/vocab/pay-elements.json" "$dst/vocab/hr-pay-elements.json"
cp "$std/formats/hr/vocab/document-kinds.json" "$dst/vocab/hr-document-kinds.json"
echo "vectors and vocabularies copied from $std"
