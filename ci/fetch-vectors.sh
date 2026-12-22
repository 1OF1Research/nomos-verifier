#!/bin/sh
# Fetch the NOMOS vector files at the pinned specification commit
# and verify every file's SHA-256 against ci/vectors.sha256.
# Fails (exit 1) on any fetch error or digest disagreement.
# Upstream path -> local name mapping follows the slice records.
set -eu
cd "$(dirname "$0")/.."

PIN=9be5dd1aed86331f5435e15e171a2d6d0defdd42
BASE="https://raw.githubusercontent.com/nomos-spec/spec/$PIN"

mkdir -p vectors
fetch() {
    # $1 = upstream path, $2 = local name
    curl -fsSL "$BASE/$1" -o "vectors/$2"
    echo "fetched $1 -> vectors/$2"
}

fetch suite-vectors/vectors-0.3.0.json            suite-vectors-0.3.0.json
fetch chain-of-trust-vectors/vectors.json         chain-vectors.json
fetch chain-of-trust-vectors/vectors-1.9.json     chain-vectors-1.9.json
fetch chain-of-trust-vectors/vectors-1.11.json    chain-vectors-1.11.json
fetch chain-of-trust-vectors/revocation-vectors-1.10.json  revocation-vectors-1.10.json
fetch chain-of-trust-vectors/revocation-mutants-1.10.json  revocation-mutants-1.10.json
fetch act-vectors/vectors.json                    act-vectors.json
fetch act-vectors/mutants.json                    act-mutants.json

# The manifest lists paths as vectors/<name>; sha256sum -c reads it as-is.
grep -v '^#' ci/vectors.sha256 | sha256sum -c -
echo "all vector digests match the pinned manifest"
