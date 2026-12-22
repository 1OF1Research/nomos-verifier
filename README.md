# nomos-verifier

An independent, clean-room Rust implementation of the NOMOS Act
verifier (NOMOS-SPEC-008), built from the published specification
texts and test vectors alone — the reference implementations were
never read. Chain resolution follows NOMOS-SPEC-007, the signature
suites NOMOS-SPEC-010, canonicalization is RFC 8785 (JCS).

It answers the Computable Authority call for an independent
implementation: every published check for the specifications it
covers passes in this repository's own CI, which fetches the
vector files at the pinned specification commit, checks their
SHA-256, and fails on any disagreement.

## What passes

Against the specification repository at commit
`9be5dd1aed86331f5435e15e171a2d6d0defdd42`:

- All 46 Act vectors (SPEC-008), field for field, plus the two
  constructed non-finite cases the implementer's guide names.
- All 1,804 derived Act mutants, in full agreement.
- The chain-of-trust vectors (SPEC-007): 14 cases at 1.7.0, 37 at
  rev. 1.9 and 41 at rev. 1.11, every case in every presentation
  order it lists (14, 78 and 86 presentations).
- The revocation-source vectors (SPEC-007 rev. 1.10): 22 cases
  and 349 derived mutants.
- The signature-suite vectors (SPEC-010): 71 cases.
- 14 unit tests, including the JCS serializer pinned against the
  sample table in RFC 8785 Appendix B.

## Run it

The CI workflow (`.github/workflows/verify.yml`) is the whole
check: it fetches the vector files at the pinned commit, verifies
their SHA-256 against `ci/vectors.sha256`, and runs every family
in one run that fails on any disagreement. Locally, the same two
commands:

```sh
sh ci/fetch-vectors.sh   # fetch + digest check
sh ci/run-all.sh         # build, unit tests, every harness family
```

## Layout

- `src/` — the verifier: JCS, the signature suites, chain
  resolution and revocation, and the Act procedure of SPEC-008
  §6 in the text's order. The harness entry points that compare
  against each vector family live in `src/main.rs`.
- `ci/` — the fetch script, the digest manifest and the one-run
  suite script.
- `record/` — the build record, slice by slice, including the
  readings the mutant corpus arbitrated and the final green
  run's raw output.

MIT. 1OF1 Research.
