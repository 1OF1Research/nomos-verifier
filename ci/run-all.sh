#!/bin/sh
# Slice 6 (CI shape): one run of the whole verifier suite.
#
# Steps: vector digest check, build, unit tests, then every harness
# family in the build plan's order (suite, chain 1.7/1.9/1.11,
# revocation vectors + mutants, Act vectors, Act mutants). Every
# step runs even if an earlier one fails; the run exits non-zero if
# any step disagrees — the call's bar is that the run fails on any
# disagreement, so a red run names exactly what remains.
#
# Usage: ci/run-all.sh [--offline]
set -u
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"

OFFLINE=""
[ "${1:-}" = "--offline" ] && OFFLINE="--offline"

SUITE=45869d03723e43df26127faa56745d10b64bbec752d5fcc15793401f0c2e9674
CHAIN17=d627be210764e9c0c44e9ced27b79109815cd18e817a720706a317f05223c1bf
CHAIN19=86e89b073845790635dd117f9ef3248a7a5ee28c46d9e70ecb612800baba352f
CHAIN111=3e6d873219604c80921d9abce9024c599fb3fbba49deb2b965c82ad79daaad1a
REVV=b621a2faea3e087e3fa453f9f9b2ca5e70223ffe911b4c8e7d34a566121e7d85
REVM=da77aa13bdd54976cb40733e92b6f7d86fac849363c1558ab69ed2286c2c511d
ACTV=42af87db2c1af04aba69c45c9699422fa6461b86ff63cab525e9433361fb96cf
ACTM=a010ea8c3e029f8c0c4515851aad520af8624e6ebe1801461def9055e933e0c1

FAILED=""
step() {
    name="$1"; shift
    echo "== $name =="
    if "$@"; then
        echo "-- $name: OK"
    else
        echo "-- $name: FAILED (exit $?)"
        FAILED="$FAILED $name"
    fi
    echo
}

step "vector digests" sh -c "grep -v '^#' ci/vectors.sha256 | sha256sum -c -"
step "build" cargo build --release --locked $OFFLINE
step "unit tests" cargo test --release --locked $OFFLINE

BIN=target/release/nomos-verifier
step "suite"            "$BIN" vectors/suite-vectors-0.3.0.json "$SUITE"
step "chain 1.7"        "$BIN" chain vectors/chain-vectors.json "$CHAIN17" 1.7
step "chain 1.9"        "$BIN" chain vectors/chain-vectors-1.9.json "$CHAIN19" 1.9
step "chain 1.11"       "$BIN" chain vectors/chain-vectors-1.11.json "$CHAIN111" 1.11
step "revocation vectors" "$BIN" revoke vectors/revocation-vectors-1.10.json "$REVV"
step "revocation mutants" "$BIN" revoke vectors/revocation-mutants-1.10.json "$REVM"
step "act vectors"      "$BIN" act vectors/act-vectors.json "$ACTV"
step "act mutants"      "$BIN" actmut vectors/act-mutants.json "$ACTM" vectors/act-vectors.json "$ACTV"

if [ -n "$FAILED" ]; then
    echo "RUN RESULT: FAILED steps:$FAILED"
    exit 1
fi
echo "RUN RESULT: all steps green"
