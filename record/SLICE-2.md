# NOMOS verifier — slice 2 record, 2026-12-20

Project: `~/workspace/hf-601/tools/nomos-verifier/` (our own code,
MIT). Owner: HF FOLLOWUP lane. Plan:
`~/workspace/hf-601/run/morning-engagements-2026-12-19/nomos-build-plan.md`.
Slice 1 record: `BUILD-START.md` (2026-12-19). This slice is step 2
of the plan's build order: the SPEC-010 signature suites, proven
against the published suite vectors. Clean-room discipline held
throughout: the specification repository's reference code and
checkers stayed unread; the contract was the vector file's own
`_readme` plus the plan's spec-derived notes. The only third-party
code read was the public API documentation/source of the RustCrypto
crates this build depends on, which is dependency documentation,
not the specification authors' work.

## What was built

- `src/keys.rs` — a small strict DER reader for PEM
  SubjectPublicKeyInfo, plus the registry of key types the closed
  suite registry admits (Ed25519, P-256, P-384, P-521, ML-DSA-65,
  ML-DSA-87). ML-DSA-44 and every other algorithm do not parse.
- `src/suites.rs` — `verify(suite, public_key_pem, payload, proof)`
  returning the vector file's own verdict shape (ok flag plus the
  failure-reason taxonomy), with the check order the taxonomy
  implies: unknown suite → unparseable/unregistered key
  (`invalid_key`) → suite/key mismatch → key validity (uncompressed
  on-curve EC points; canonical, on-curve, non-small-order Ed25519
  points, with the y ≥ p non-canonical encoding refused explicitly;
  exact ML-DSA key lengths) → canonical encodings (padded standard
  base64 for the plain suites, unpadded base64url for WebAuthn,
  exact signature lengths, EC scalars in [1, n−1], a zero scalar
  being `bad_encoding`) → low-S on the plain EC suites (`high_s`;
  WebAuthn has no low-S rule and its high-S vector is accepted) →
  WebAuthn semantics (client-data type, challenge = base64url of
  SHA-256(payload) — confirmed byte-for-byte against the valid
  vector before coding — user-verification flag) → the cryptography
  itself (`bad_signature`).
- Cryptography is carried entirely by maintained RustCrypto crates:
  `ed25519-dalek` 2.2.0 / `curve25519-dalek` 4.1.3, `p256` 0.13.2,
  `p384` 0.13.1, `p521` 0.13.3 with `ecdsa` 0.16.9 (each curve's
  Verifier applies the suite's own digest), and `ml-dsa` 0.1.2 for
  FIPS 204. No cryptography was hand-rolled; the only hand-written
  arithmetic is big-endian scalar comparison and a one-bit shift
  for the low-S bound, both pinned by unit tests against published
  constants.
- The harness (`src/main.rs`) now also runs every case through
  `suites::verify` and compares the full verdict — ok flag and
  reason — against the case's published `expected`, printing
  per-family counts and failing the run on any mismatch.

## Result — 2026-12-20 (this machine, htch-runtime)

Vector file: `vectors/suite-vectors-0.3.0.json`, SHA-256 verified
against the slice-1 record (`45869d03…e9674`) before the run.
Full raw output saved at `slice-2-harness-2026-12-20.txt` in this
directory; harness exit code 0.

| Family | Matched | Census |
| --- | --- | --- |
| Ed25519 | 8 | 8 |
| ES256 | 11 | 11 |
| RS256 (unknown suite) | 1 | 1 |
| none (unknown suite) | 1 | 1 |
| WebAuthn-ES256 | 10 | 10 |
| ES384 | 10 | 10 |
| ES512 | 9 | 9 |
| ML-DSA-65 | 10 | 10 |
| ML-DSA-87 | 10 | 10 |
| HashML-DSA-65 (unknown suite) | 1 | 1 |
| **Total** | **71** | **71** |

Every case matched on both the ok flag and the failure reason —
all ten valid cases accepted, all 61 refusals carrying the exact
published reason. Unit tests: 8 passed, 0 failed (3 JCS from
slice 1, 2 SPKI parsing, 3 suite helpers including the P-256
half-order constant and the canonical-base64 rules). The slice-1
JCS payload idempotence still holds at 71/71 in the same run.
There were no failing cases to record: the suite passed whole on
its first full run, after the design survey of all 71 cases'
shapes (names, reasons, proof forms) recorded in this pass's work.

## ML-DSA disposition — implemented, gate cleared

The plan named ML-DSA the long pole, and slice 1 recorded that its
21 cases gate the suite check. The maintained RustCrypto `ml-dsa`
crate (0.1.2, with `module-lattice`) was available in the local
registry cache and its API fits the suite exactly:
`VerifyingKey::decode` over the encoded key bytes, `Signature::
decode` over the encoded signature, and `verify_with_context`
with an empty context string — the FIPS 204 pure form SPEC-010
names. All 20 ML-DSA-65/87 cases matched, including both hedged
second signatures, the with-context signatures correctly refused
under the empty context (`bad_signature`), the malformed hints
(`bad_signature` at full length), the one-byte-short signature
(`bad_encoding`), and the cross-parameter-set cases
(`bad_encoding` / `suite_key_mismatch`). The truncated-key case is
caught by the exact-length key check (its DER is one byte short,
common prefix — measured firsthand from the vector data). No
post-quantum cryptography was hand-rolled.

## JCS owed step — carried, named

The ECMAScript exponent-form refinement at extreme magnitudes in
`src/jcs.rs` is **not** closed by this slice, by scope: suite
verification consumes the exact payload bytes carried in
`payload_b64` — no canonicalization stands anywhere in the
`verify` path — so the refinement does not fall inside this
slice's work. It remains the named first test set for the
seal-hash work (plan step 1 remainder), where canonical bytes are
hashed: when the chain vectors land (slice 3), their seal hashes
are the check that can prove or break it. The module doc in
`src/jcs.rs` already carries the note; this record carries the
reason it stayed open.

## Where this slice is sensitive (named, per the standing rule)

- The check *order* is only observable where a case carries two
  faults at once; the published vectors never do, so the order
  above is derived from the taxonomy, not proven by it. A future
  vector set with compound faults could re-rank two adjacent
  checks (most plausibly key-validity vs. encoding) without any
  current case noticing.
- WebAuthn: the rpIdHash is not compared against the client-data
  origin in this slice — no vector exercises that binding (the
  valid case's rpIdHash does equal SHA-256 of the origin host,
  measured firsthand), so the check is neither implemented nor
  missed by the suite. If the spec text binds them, that is a
  candidate specification question for the call, to settle from
  the text before slice 3 relies on it.
- Ed25519 verification uses dalek's standard `verify`; the
  vectors do not exercise cofactor or ZIP-215 edge behaviour, so
  no stricter mode was adopted on speculation.
- The ML-DSA result rides on one crate's FIPS 204 reading
  (`ml-dsa` 0.1.2). The 20 matching cases — including hedged
  signatures and malformed hints — are the evidence it agrees
  with the specification authors' generator on this material;
  the Act and chain vector files may exercise ML-DSA differently
  (the slice-1 census question), which slice 3+ will surface.

## Grade evidence (rubric v1.2)

```
RUBRIC v1.2 | P974 | 2026-12-20
truth: 85 | SLICE-2.md + slice-2-harness-2026-12-20.txt — every claim maps to the saved harness output or a named unit test; softness is scope (WebAuthn rpIdHash binding unexercised), not accuracy
eligibility: 90 | call read firsthand 2026-12-19 (BUILD-START.md, plan); open rolling call, no bars; re-verification owed at the 2027-01-15 finish check
artifact: 45 | steps 1–2 of the plan's six stand (JCS materially, suites wholly at 71/71); chain, revocation, the Act verifier, and CI do not exist yet
venue_proof: 10 | nothing shown at the venue; no public repository or CI run exists yet
live_route: 50 | invited pull request adding one implementations-table row, read firsthand; unexercised
competitiveness: 20 | no listing or traction; the founding seat attaches to a passing implementation, which this is not yet
readiness: 30 | weakest gates: artifact completeness (G4) and venue proof — the package cannot go to the door
headline: 30
gates: G1=pass G2=pass G3=pass G4=cap G5=pass G6=cap G7=n/a G8=pass G9=pass G10=cap G11=cap G12=n/a G13=n/a G14=n/a G15=pass
escalation: raven-only | internal build milestone grading; ChatGPT earns its place at the public-package stage (the invited PR), not on a mid-build re-weigh
```

Headline moves 20 → 30: the cryptographic floor of the build —
the step the plan called the long pole — is now proven whole
against the published material. The remaining distance is the
verifier logic itself (steps 3–5) and CI, which is most of the
work and all of the venue-visible proof.

## Next slice (slice 3)

Plan step 3: certificates and chain resolution (SPEC-007 base
1.7.0 plus the draft revisions the vectors exercise), checked in
the authors' order — chain vectors.json (14), vectors-1.9.json
(37 cases in every listed presentation order), vectors-1.11.json
(41) — fetching the vector files at the same pinned commit
`9be5dd1` with SHA-256 checks recorded before any run. The
seal hashes inside those files are also where the carried JCS
number-extremes step gets its first real test. After slice 3:
revocation (step 4), the Act verifier (step 5), CI (step 6).
The call stays in Draft; nothing is published, posted, or sent
until an outside implementation — this one — passes whole.
