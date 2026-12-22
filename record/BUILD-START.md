# NOMOS verifier — dated build start, 2026-12-19

Project: `~/workspace/hf-601/tools/nomos-verifier/` (our own code,
MIT). Owner: HF FOLLOWUP lane. Plan:
`~/workspace/hf-601/run/morning-engagements-2026-12-19/nomos-build-plan.md`.

## What exists after this pass

- Cargo skeleton: `src/lib.rs`, `src/jcs.rs`, `src/main.rs`
  (harness). Builds clean; 3 unit tests pass.
- `src/jcs.rs` — RFC 8785 canonicalization over `serde_json::Value`:
  UTF-16 member sorting, RFC 8785 string escaping, exact integer
  number path (4.0 → "4"). Named remaining refinement, in the module
  doc: ECMAScript exponent form at extreme magnitudes, where Rust's
  shortest-round-trip rendering can differ; that is the first test
  set to add when the seal-hash checks begin.
- Harness (`src/main.rs`): takes a vector file and its expected
  SHA-256, verifies the digest, parses, counts cases per suite, and
  runs JCS idempotence (canonicalize → re-parse → canonicalize →
  byte-compare) over every case's decoded payload.

## Material fetched (data only; no third-party code read or run)

- `vectors/suite-vectors-0.3.0.json` from the specification
  repository at the plan's pinned commit
  `9be5dd1aed86331f5435e15e171a2d6d0defdd42`, path
  `suite-vectors/vectors-0.3.0.json`.
- SHA-256: `45869d03723e43df26127faa56745d10b64bbec752d5fcc15793401f0c2e9674`
  (228,657 bytes).

## First harness run, 2026-12-19 (this machine, htch-runtime)

- digest: matches the recorded value above.
- spec: NOMOS-SPEC-010 0.3.0; cases: **71** (the plan's census holds).
- Per suite: Ed25519 8, ES256 11, RS256 1, none 1, WebAuthn-ES256 10,
  ES384 10, ES512 9, ML-DSA-65 10, ML-DSA-87 10, HashML-DSA-65 1.
  ML-DSA is exercised by 21 cases, so it gates slice 1's suite check
  as the plan feared; the cached `ml-dsa` crate is the candidate
  implementation to evaluate first.
- JCS payload idempotence: 71 of 71 payloads OK.

## Not yet done (slice 1 remainder)

- Signature verification itself (no suite case has been *verified*
  yet — the harness only canonicalizes payloads so far).
  **Done in slice 2, 2026-12-20: 71/71 suite cases matched on ok
  flag and reason — see `SLICE-2.md`.**
- ECMAScript number extremes (carried by slice 2 with its reason
  recorded in `SLICE-2.md`: the verify path consumes exact payload
  bytes, so the refinement belongs to the seal-hash work);
  seal-hash reproduction inside the vector files; CI. All per the
  plan's order of work, finish check 2027-01-15 on P974.
  **Closed in slice 3, 2026-12-20: the ECMAScript layout is
  implemented whole and pinned against RFC 8785 Appendix B, and
  the seal hashes reproduce across all three chain vector files
  (92 cases, 178 presentations) — see `SLICE-3.md`. The seal
  inputs themselves carry no float-path numbers, so the RFC
  table, not the seals, is the exponent form's proof.**
