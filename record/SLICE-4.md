# NOMOS verifier — slice 4 record, 2026-12-21

Project: `~/workspace/hf-601/tools/nomos-verifier/` (our own code,
MIT). Owner: HF FOLLOWUP lane. Plan:
`~/workspace/hf-601/run/morning-engagements-2026-12-19/nomos-build-plan.md`.
Prior records: `BUILD-START.md` (slice 1, 2026-12-19),
`SLICE-2.md` (slice 2, 2026-12-20, suite 71/71), `SLICE-3.md`
(slice 3, 2026-12-20, chain 92/92 in every listed order),
`SLICE-3-INPUT.md` (the Act-family census, verified 2026-12-20).
This slice is step 4 of the plan's build order: revocation
sources (SPEC-007 rev. 1.10.0) — revocation statements, the
§5.1a authority rule, signed lists, `as_of` — checked against
the 22 hand-written revocation vectors and then for agreement
on the 349 revocation mutants. Clean-room discipline held
throughout: the contract was the revision text and each vector
file's own `_readme`; the authors' reference code, checkers
and mutant generator stayed unread. The only third-party code
read was the public documentation of the crates this build
already depends on.

## Material fetched (data and specification text only, pinned commit)

Source repository: github.com/nomos-spec/spec at the plan's
pinned commit `9be5dd1aed86331f5435e15e171a2d6d0defdd42`, fetched
2026-12-21 into `vectors/` beside the earlier files:

| File | Repo path | Bytes | SHA-256 |
| --- | --- | --- | --- |
| `revocation-vectors-1.10.json` | `chain-of-trust-vectors/revocation-vectors-1.10.json` | 56,397 | `b621a2faea3e087e3fa453f9f9b2ca5e70223ffe911b4c8e7d34a566121e7d85` |
| `revocation-mutants-1.10.json` | `chain-of-trust-vectors/revocation-mutants-1.10.json` | 767,548 | `da77aa13bdd54976cb40733e92b6f7d86fac849363c1558ab69ed2286c2c511d` |

Specification text read at the same commit (read as text in
/tmp, not copied into this project): `spec/drafts/NOMOS-SPEC-007-rev-1.10.0.md`
(13,587 bytes, SHA-256
`48f7a27c17482e6035d59f4e882c14f0f3f7070971f758381482b31ecb0c5a86`).

## Verified census (counted from the files, 2026-12-21)

Counted the way `SLICE-3-INPUT.md` verified the Act family —
from the fetched files themselves, before any run:

- **Revocation vectors: 22.** `cases` array length 22, matching
  the README table and IMPLEMENTING.md step 4. Every case
  carries the same seven fields (`name`, `description`,
  `root_public_key_pem`, `now`, `own_certs`, `list`,
  `expected`). The file's `_readme` states the comparison:
  apply §5.3a to `list` with `root_public_key_pem`, `own_certs`
  and `now`, and compare with `expected` field for field
  (revoked_kids and revoked_certs sorted); expectations were
  written by hand. Expected-decision spread: OK 21,
  MALFORMED (`bad_list`) 1. Among the OK cases, 6 establish an
  `as_of` and 15 do not.
- **Revocation mutants: 349.** `cases` array length 349, and
  the file's own `count` field also reads 349 — the two agree.
  Every mutant names one base case in its `case` field: all 22
  bases appear, 12 to 21 mutants per base (the two-statement
  bases carry 21; `malformed_list` carries none — it is already
  the failure shape). The 21 mutation kinds are the small
  deliberate changes the names say: drop/corrupt a statement or
  a certificate, swap a statement's suite, corrupt the list
  signature, reverse everything, move certificates between the
  list and the relying party, re-pin the root to another key of
  the case, move the clock before the statements or after the
  certificates expire. The file's `_readme` states the bar:
  `expected` is the reference's verdict, and a second
  implementation must agree on every field.

## What was built

- `src/revocation.rs` — §5.3a as one procedure. Step 1, the
  list shape gate (the four named fields are strings,
  `statements` is an array, `key_certs` when present is an
  array of at most 1,000 well-formed certificates), else
  MALFORMED `bad_list`. Step 2, the pool: the list's
  `key_certs` ∪ the relying party's `own_certs`, each
  certificate once by fingerprint. Step 3, every statement
  evaluated by §5.1a in rule order, the first failed rule
  naming the ignored reason — rule 1 shape (exactly one of
  `revoked_kid` / `revoked_fingerprint`; the five named fields
  strings; `issued_at` parses and is not later than `now`) →
  `bad_statement`; rule 2, a pool certificate the signer
  issued for the target (child kid, or fingerprint, with
  `parent_kid` = the statement's `kid`) → `no_certificate`;
  rule 3, the signer is the root or resolves to it within the
  pool at `issued_at`, no revocation consulted →
  `signer_not_recognized`; rule 4, that certificate's §3.2
  signature verifies under the signer's key →
  `bad_certificate_signature`; rule 5, the statement's
  signature verifies under the signer's key, with the
  statement's suite, over the payload its kind names
  (JCS of {revoked_kid, reason, issued_at} or
  {revoked_fingerprint, reason, issued_at} — the field name is
  part of the payload, so one kind's signature can never be
  read as the other's) → `bad_signature`. Step 4, `as_of`: the
  list signer's kid is the root's or resolves to it within the
  pool at `generated_at` **under the revocations step 3
  established**, `generated_at` is not later than `now`, and
  the list signature verifies under that key, with the list's
  suite, over JCS({generated_at, statements}) — the statements
  verbatim, so any later change to a statement breaks the
  list's date as well as its own verdict.
- `src/chain.rs` — two additions, no behaviour change to the
  chain modes (all three chain files still pass whole, below).
  A `Purpose::Signing` admission: the target's effective scope
  must permit the suite the key signs with (§3.6), and no
  other dimension refuses — the purpose §5.1a rule 3 names.
  And `key_resolves`, the §4.2a resolution rule 3 and step 4
  share: it runs no §4.4 gate over the presented set (a
  revocation pool is the relying party's own material, may
  hold far more than the §4.5 cap of 20, and a certificate
  that is not well-formed can never be a hop on a validating
  path, so the pool is filtered to well-formed certificates
  first), and it consults revocation exactly as its caller
  passes it. The per-certificate shape checks were factored
  into `cert_well_formed`, shared by the §4.4 gate, the
  §5.3a step-1 gate and the pool filter.
- The signer's key material is taken from the certificate
  whose stated child kid is the signer **and** whose key the
  kid actually binds to (SPEC-001 §8.4): a certificate merely
  claiming the kid does not lend its key to rules 4, 5 or the
  list signature.
- The harness gained a `revoke` mode: digest check, then
  every case's source verified and compared with `expected`
  for exact field-for-field equality.

## Result — 2026-12-21 (this machine, htch-runtime)

Full raw output: `slice-4-harness-2026-12-21.txt` in this
directory (unit tests, the slice-2 and slice-3 regressions,
and both revocation runs; every harness exit code 0).

| Set | Matched | Census |
| --- | --- | --- |
| Revocation vectors, rev. 1.10.0 | **22** | 22 |
| Revocation mutants, rev. 1.10.0 | **349** | 349 |
| **Total** | **371** | **371** |

Every case matched on every compared field — decision, reason
code, the revoked kids and certificates (sorted), the ignored
statements with each one's first failed rule, and `as_of`
present exactly when the list's date counts. The regressions
stand in the same run: suite 71/71, chain 14/14 + 37/37 (78
presentations) + 41/41 (86 presentations), and 14 unit tests
pass (1 new: the §5.3a shape gate and the unrecognized-signer
date).

Two readings the texts left open were settled by the material
itself, both now pinned by the 371 agreeing cases:

- **The rule-3 / step-4 purpose.** §5.1a rule 3 says the
  purpose "admits any effective scope that permits the
  statement's algorithm (§3.6)"; §5.3a step 4 does not repeat
  the clause for the list signer. This build applies the same
  suite-permission purpose in both places. The discriminating
  case is `passkey_cannot_revoke`: the passkey's effective
  scope permits only WebAuthn-ES256, so its ES256 statement
  fails rule 3 as `signer_not_recognized` — and 371 cases,
  including every suite-swap and signer mutant, agree with the
  shared reading.
- **The parent's key is the key the kid binds to.** Rules 4
  and 5 verify "under the parent's key"; where several pool
  certificates state the same child kid, this build takes the
  one whose key material the kid binds to. The forged-parent
  family (18 mutants on `forged_parent_ignored` alone) agrees.

## Where this slice is sensitive (named, per the standing rule)

- Rule 1's letter: the shape rule enumerates the five fields
  that must be strings and does not name the target's type. A
  non-string `revoked_kid` therefore passes rule 1 in this
  build and fails rule 2 (`no_certificate`), because no
  certificate's child kid equals a non-string. No case in
  either file carries a non-string target, so the reading is
  unexercised; a future vector with one would arbitrate it.
- Step 4's purpose (above) is a reading, not a quotation: if
  a list signer resolved to the root but its effective scope
  did not permit the list's suite, this build establishes no
  `as_of`. No case separates the readings.
- Resolution inside §5.1a/§5.3a uses rev. 1.9 semantics —
  1.10 revises 1.9 — so rev. 1.11's statement-authority rule
  does not fire on a revocation parent's path. No revocation
  case carries a claim or consent term introduced below the
  root on a signer's path, so the choice is unexercised here.
- `key_resolves` filters the pool to well-formed certificates
  before enumerating paths. A certificate failing the shape
  checks could never validate a hop (checks 1–5 of §3.3 would
  refuse it), so the filter changes no outcome; it exists so
  a malformed pool entry cannot reach the field accesses the
  §4.4 gate normally guards.
- Timestamps keep slice 3's whole-second precision. Every
  fixture time is whole; a statement issued inside a
  fractional second of `now` would be decided at the
  neighbouring second.
- §5.6 (refusing to commit on stale revocation knowledge) is
  relying-party policy, not a verdict shape: no vector
  exercises it and this slice builds none of it. It belongs
  to the Act layer's configuration, if anywhere.

## Grade evidence (rubric v1.2)

```
RUBRIC v1.2 | P974 | 2026-12-21
truth: 90 | SLICE-4.md + slice-4-harness-2026-12-21.txt — every claim maps to a saved harness run; the two readings the texts under-determine (the shared suite-permission purpose, the binding-checked signer key) are named in the record and were arbitrated by the 371 agreeing cases, not smoothed over
eligibility: 90 | call read firsthand 2026-12-19 (BUILD-START.md, plan); open rolling call, no bars; re-verification owed at the 2027-01-15 finish check
artifact: 70 | steps 1–4 of the plan's six stand (JCS whole including number extremes; suites 71/71; chain 92/92 in every listed order; revocation 22/22 vectors and 349/349 mutants); the Act verifier and CI do not exist yet
venue_proof: 10 | nothing shown at the venue; no public repository or CI run exists yet
live_route: 50 | invited pull request adding one implementations-table row, read firsthand; unexercised
competitiveness: 20 | no listing or traction; the founding seat attaches to a passing implementation, which this is not yet
readiness: 50 | weakest gates: artifact completeness (G4) and venue proof — the passing bar (all 46 Act vectors and 1,804 mutants, proven by CI) is not met, so the package cannot go to the door
headline: 50
gates: G1=pass G2=pass G3=pass G4=cap G5=pass G6=cap G7=n/a G8=pass G9=pass G10=cap G11=cap G12=n/a G13=n/a G14=n/a G15=pass
escalation: raven-only | internal build milestone grading; ChatGPT earns its place at the public-package stage (the invited PR), not on a mid-build re-weigh
```

Headline moves 40 → 50: revocation — the plan step whose
authority rule is the revision's whole point — is now proven
whole against the hand-written expectations and in full
agreement with the reference on all 349 derived mutants,
with no regression in the earlier steps. The remaining
distance is the Act verifier itself (step 5; census already
verified in `SLICE-3-INPUT.md`) and CI (step 6), and all of
the venue-visible proof.

## Next slice (slice 5)

Plan step 5: the Act verifier (SPEC-008 0.7.0), in §6 step
order — envelope, audience, window, nonce, chain and seal,
revocation and currency, testimony, fact channels and types,
three-valued evaluation, consent counting — consuming slices
1–4. Check: the 46 Act vectors plus the 2 non-finite cases
IMPLEMENTING.md's "48 passed" names (in neither file; to be
constructed from the text, per `SLICE-3-INPUT.md`), then
agreement on all 1,804 Act mutants. The candidate credited
errata ride along: SPEC-008's 43/29 against the counted 46,
the chain README's 91 orders against the counted 78, and the
candidate-order ambiguity of `SLICE-3.md` — each filed only
when the build reaches the door. The call stays in Draft;
nothing is published, posted, or sent until an outside
implementation — this one — passes whole.
