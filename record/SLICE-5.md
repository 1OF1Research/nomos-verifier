# NOMOS verifier — slice 5 record, 2026-12-21

Project: `~/workspace/hf-601/tools/nomos-verifier/` (our own code,
MIT). Owner: HF FOLLOWUP lane. Plan:
`~/workspace/hf-601/run/morning-engagements-2026-12-19/nomos-build-plan.md`.
Prior records: `BUILD-START.md` (slice 1), `SLICE-2.md` (suite
71/71), `SLICE-3.md` (chain 92/92), `SLICE-3-INPUT.md` (the Act
census), `SLICE-4.md` (revocation 371/371). This slice is step 5
of the plan's build order: the Act verifier (SPEC-008), in §6
step order, on top of slices 1–4. Clean-room discipline held:
the contract was the specification prose (SPEC-008, SPEC-001
§3.5/§3.7/§4, amendments 2.2.0/2.3.0/2.4.0, IMPLEMENTING.md) and
each vector file's own text; the authors' reference code,
checkers and mutant generator were never read. A clone of the
spec repository was not used (it was stopped by an
execution-risk check during this pass); individual text files
were fetched raw at the pinned commit and read as text.

## Material (pinned commit 9be5dd1aed86331f5435e15e171a2d6d0defdd42)

Specification text fetched raw and verified by SHA-256 before
any run: SPEC-008 (45,178 B, sha256
`9ab7748eebb3371f103a3660962af0a2727bcb9a5689ba7efc0e2e4f5d608e53`,
matching the SLICE-3-INPUT record), IMPLEMENTING.md (8,808 B,
sha256 `be5ccb3844c636c9f606b3121e6b770eed5f0a44b1c1b2479960dc77c8100de0`),
SPEC-001 (39,371 B), amendments 2.2.0 / 2.3.0 / 2.4.0 from
`spec/drafts/` (3,681 / 2,554 / 2,366 B). Act data, already on
disk and census-verified 2026-12-20: `vectors/act-vectors.json`
(46 cases, sha256
`42af87db2c1af04aba69c45c9699422fa6461b86ff63cab525e9433361fb96cf`);
`vectors/act-mutants.json` (1,804 cases, the file's own `count`
field agreeing, sha256
`a010ea8c3e029f8c0c4515851aad520af8624e6ebe1801461def9055e933e0c1`).

## What was built

- `src/act.rs` — the §6 procedure in the text's order: envelope,
  audience, window, nonce; chain and seal; revocation and
  currency; testimony; fact channels and types; three-valued
  evaluation; consent counting — over the slice 1–4 machinery.
- `src/chain.rs` — one addition: `consent_paths`, the §4.4
  path-independence enumeration (every admitted path's approver
  term), which consent counting reads. No behaviour change to
  the chain modes.
- `src/main.rs` — `act` and `actmut` harness modes. `actmut`
  derives each mutant from its base vector by the transformation
  its kind names and compares field-for-field with the file's
  expected verdict; a kind whose changed value the name does not
  determine is counted underived, never guessed silently.
- One Act-layer accommodation, recorded here because it is a
  reading: the Act pool's certificates carry `"scope": null`
  where the chain files omit the field, and the chain shape gate
  refused it. The Act layer strips a null `scope` from presented
  certificates before any chain call. Scope is in neither the
  §3.2 signed payload nor the §5.4 fingerprint, and reads as no
  terms everywhere else, so the strip changes nothing else.
  Slices 1–4 code is otherwise untouched.
- `regex = "=1.13.2"` added (from the local cargo cache) for the
  fact-type `matches()` check.

## Result — 2026-12-21 (this machine, htch-runtime)

Raw outputs: `slice-5-harness-2026-12-21.txt` in this directory,
and the full mutant run at
`~/workspace/hf-601/run/morning-engagements-2026-12-21/actmut-run-4.txt`.

| Set | Matched | Census |
| --- | --- | --- |
| Act vectors | **46** | 46 |
| Constructed non-finite cases (NaN, Infinity amounts, built in memory from the authorized_by_rule Act; both MALFORMED) | **2** | 2 |
| Act mutants derived and agreeing | **1,715** | 1,804 |
| Act mutants disagreeing (one shape, below) | 42 | — |
| Act mutants underived (below) | 47 | — |

The IMPLEMENTING.md step-5 check — the 46 vectors plus the 2
constructed non-finite cases, 48/48 — is complete. The §4.3
binding digest is verified independently of the vectors: case
1's computed digest `c5721d3a…` equals the identity mutant's
expected `act_digest`. Regressions in the same run, all green:
suite 71/71; chain 14/14, 37/37 (78 presentations), 41/41 (86
presentations); revocation vectors 22/22 and mutants 349/349;
14 unit tests.

### The mutant agreement, stated exactly

The harness derives a mutant only where the kind name (or a
digest pin) determines the transformation. Readings the mutants
themselves arbitrated, each now pinned by the agreeing cases:

- FACT_SOURCE_VIOLATION results carry `declared` (the input's
  declared source) and `supplied_via` (the arriving channel); a
  fact arriving through more than one channel carries reason
  `duplicate`.
- Testimony resolution failure maps ISSUER_NOT_RECOGNIZED to
  reason `witness_issuer_not_recognized`; consent resolution
  failure maps it to `approver_issuer_not_recognized`.
- Consent counting reads B′: every presented consent is checked
  in full (resolution against its own stated role, binding,
  signature); only valid consents for the required role with
  decision approve count.
- Step-1 MALFORMED results carry reason `bad_envelope`;
  VERSION_UNVERIFIED results carry `artifact_id`; INCOMPLETE
  results carry `rule` (the deciding decision's id, or null),
  `in_force_source`, and `currency_policy`.
- The §6.0 unevaluable-rules refusal sits at the entry of
  evaluation (after testimony and the fact checks), not at step
  5b: on the set-outcome base, testimony and fact mutants are
  reported first. The ambiguous-escalation refusal stays at 5b.
- `relabel_testimony_N` sets the statement's algorithm to
  "ES256": an Ed25519 statement then fails with
  `suite_key_mismatch` under its original claim, and the ES256
  witness's own statements are untouched by the relabel (their
  Acts still authorize with the base digest).
- `change_param_amount` multiplies the amount by ten — pinned
  exactly: a JCS digest tool reproduced all 14 digest-carrying
  mutants of this kind under ×10 and no other candidate tried;
  a string amount repeats tenfold, which is what produces the
  one FACT_TYPE_VIOLATION on the wrong-type base.
- `change_param_has_cosigner` sets a wrong-typed value (the
  string "true"); every base reaching step 7 expects
  FACT_TYPE_VIOLATION for it. No digest-carrying mutant of this
  kind exists, so the exact wrong value is a reading, not a pin.
- `role_consent_N` swaps SENIOR_APPROVER ↔ REVIEWER;
  `relabel_seal` flips the seal's signature algorithm;
  `bad_authority` sets the seal status to "draft".
- `widen_cert_N` removes the certificate's scope restriction
  (the maximal widening): it agrees on 199 of 241 cases.

The 42 disagreements are one shape: widening the **sealing**
certificate (index 0 in the standard pool; the sealing cert in
the tree pool) is expected to fail as ISSUER_NOT_RECOGNIZED
with reason `bad_signature` on 41 of 46 bases (the remaining 5
are decided at earlier steps). Under the §3.2 payload the
vectors themselves verify — {parent_kid, child_kid,
child_public_key_pem}, scope unsigned and unfingerprinted — no
scope-only change can break that certificate's signature. The
prose does not state the behaviour; it is recorded here as an
open reading, not smoothed over: the reference evidently treats
a scope appearing on (or being widened on) that certificate as
invalidating it, by a mechanism the texts available to this
build do not name.

The 47 underived mutants are `change_param_loan_purpose` (46)
and `change_param_terms` (1): the replacement value is
determined by neither the kind name nor any digest. For
loan_purpose the search was exhaustive over the candidates
available without reading the generator — every string in both
vector files, case and case-transform variants, key renames,
and non-string values — and no candidate reproduced a
digest-carrying mutant's expected `act_digest`. Both kinds stay
underived rather than fitted.

## Where this slice is sensitive (named, per the standing rule)

- The widening disagreement above is the slice's open edge:
  one transformation family, one certificate position, 42
  cases. A future vector or text that names how a scope change
  on the sealing certificate is treated would arbitrate it.
- `change_param_has_cosigner`'s exact wrong value is unpinned
  (no digest carries it); the verdict family is pinned, the
  value is a reading.
- The null-`scope` strip is an Act-layer reading of the pool's
  presentation shape; a presented certificate with a non-null
  malformed scope is untouched by it and goes through the chain
  gate as written.
- Timestamps keep the earlier slices' whole-second precision;
  every Act fixture time is whole.

## Grade evidence (rubric v1.2)

```
RUBRIC v1.2 | P974 | 2026-12-21
truth: 90 | SLICE-5.md + slice-5-harness-2026-12-21.txt + actmut-run-4.txt — every claim maps to a saved run; the one disagreement family (widening the sealing certificate, 42) and the two underived kinds (47) are named with their searches, not smoothed over
eligibility: 90 | call read firsthand 2026-12-19 (BUILD-START.md, plan); open rolling call, no bars; re-verification owed at the 2027-01-15 finish check
artifact: 80 | steps 1–5 of the plan's six stand (JCS whole; suites 71/71; chain 92/92; revocation 371/371; the Act verifier passes the full 48-case vector check and agrees with the reference on 1,715 of 1,804 mutants, with 42 disagreements of one documented shape and 47 underived); CI (step 6) does not exist yet
venue_proof: 10 | nothing shown at the venue; no public repository or CI run exists yet
live_route: 50 | invited pull request adding one implementations-table row, read firsthand; unexercised
competitiveness: 20 | no listing or traction; the founding seat attaches to a passing implementation — the vector check passes whole, the mutant bar does not yet
readiness: 50 | weakest gates: mutant agreement in full and venue proof — the passing bar (all 46 Act vectors and 1,804 mutants, proven by CI) is not met, so the package cannot go to the door
headline: 50
gates: G1=pass G2=pass G3=pass G4=cap G5=pass G6=cap G7=n/a G8=pass G9=pass G10=cap G11=cap G12=n/a G13=n/a G14=n/a G15=pass
escalation: raven-only | internal build milestone grading; ChatGPT earns its place at the public-package stage (the invited PR), not on a mid-build re-weigh
```

Headline holds at 50: the Act verifier — the plan's central
step — now stands and passes its whole vector check, but the
shelf's plain-number rule grades the package against its
passing bar, and that bar (full mutant agreement, proven by
CI) is not met. The remaining distance is the 42-case widening
reading, the 47 underived mutants, CI (step 6), and all of the
venue-visible proof.

## Next (slice 6, and the finish check)

Plan step 6: CI over all six slices' harnesses. The widening
reading and the two underived kinds ride to the 2027-01-15
whole-build finish check named in the lane register; if a text
or vector that arbitrates them appears before then, the
readings are revisited firsthand. The candidate credited
errata ride along unchanged (SPEC-008's 43/29 against the
counted 46; the chain README's 91 against the counted 78; the
candidate-order ambiguity of SLICE-3.md), each filed only when
the build reaches the door. The call stays in Draft; nothing
is published, posted, or sent until an outside implementation
— this one — passes whole.
