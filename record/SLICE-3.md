# NOMOS verifier — slice 3 record, 2026-12-20

Project: `~/workspace/hf-601/tools/nomos-verifier/` (our own code,
MIT). Owner: HF FOLLOWUP lane. Plan:
`~/workspace/hf-601/run/morning-engagements-2026-12-19/nomos-build-plan.md`.
Prior records: `BUILD-START.md` (slice 1, 2026-12-19),
`SLICE-2.md` (slice 2, 2026-12-20, suite 71/71),
`SLICE-3-INPUT.md` (the Act-family census, verified 2026-12-20).
This slice is step 3 of the plan's build order: key certificates
and chain resolution (SPEC-007 base 1.7.0 plus the draft
revisions 1.8.0, 1.9.0 and 1.11.0), checked against the three
chain vector files. Clean-room discipline held throughout: the
contract was the specification texts and each vector file's own
`_readme` (plus the chain vectors' directory README, which the
base file's `_readme` points to); the authors' reference code,
generators and checkers stayed unread. The only third-party code
read was the public documentation of the crates this build
depends on.

## Material fetched (data and specification text only, pinned commit)

Source repository: github.com/nomos-spec/spec at the plan's
pinned commit `9be5dd1aed86331f5435e15e171a2d6d0defdd42`, fetched
2026-12-20 into `vectors/` beside the earlier files:

| File | Repo path | Bytes | SHA-256 |
| --- | --- | --- | --- |
| `chain-vectors.json` | `chain-of-trust-vectors/vectors.json` | 25,420 | `d627be210764e9c0c44e9ced27b79109815cd18e817a720706a317f05223c1bf` |
| `chain-vectors-1.9.json` | `chain-of-trust-vectors/vectors-1.9.json` | 79,431 | `86e89b073845790635dd117f9ef3248a7a5ee28c46d9e70ecb612800baba352f` |
| `chain-vectors-1.11.json` | `chain-of-trust-vectors/vectors-1.11.json` | 88,137 | `3e6d873219604c80921d9abce9024c599fb3fbba49deb2b965c82ad79daaad1a` |

Specification texts read at the same commit (read as text in
/tmp, not copied into this project): `spec/NOMOS-SPEC-007.md`
(1.7.0), `spec/drafts/NOMOS-SPEC-007-rev-1.8.0.md`,
`spec/drafts/NOMOS-SPEC-007-rev-1.9.0.md`,
`spec/drafts/NOMOS-SPEC-007-rev-1.11.0.md`, the seal sections of
`spec/NOMOS-SPEC-001.md` (§3.10, §8), `IMPLEMENTING.md`, and the
chain vectors' `README.md`. RFC 8785 was read for the number
work below.

## What was built

- `src/chain.rs` — chain resolution. Target-first enumeration
  of candidate paths over the unordered certificate set
  (§4.2a), each candidate validated root-first in rev. 1.9
  §3.3's normative order: canonical child key → kid binding →
  suite permission from the parent's effective scope → the
  parent's signature over the §3.2 payload (carried by slice 2's
  suite verifier, so the SPEC-010 reason taxonomy flows through)
  → validity window → certificate revocation by §5.4
  fingerprint → key revocation → scope parse → narrowing,
  including rev. 1.11's statement-authority rule (a `claim` or
  `consent` term may be introduced only by the root or below a
  key already carrying that dimension, else
  `statement_below_root`). The first candidate that validates
  and whose effective scope the purpose admits resolves the
  key; if none does, the first candidate's failure is reported.
  Scope is a real model, not a string: the seven dimensions
  (artifact, industry, jurisdiction, claim, consent, suite,
  approver) with their narrowing rules, the ordered effective
  scope of §3.8, and both admission shapes (artifact, and
  statement of a kind/name/suite against the act's authority
  meta). For an artifact, the seal is checked once after the
  path is chosen (§4.7): SHA-256 over the JCS form of the
  artifact without its seal, then the signature over
  JCS({hash, signed_by}) under the resolved key. Freshness
  staples (§5.5) are verified against each hop's certifying
  parent for the base file's coverage cases. The MALFORMED
  gates run first, in §4.4's order (certificate set, then
  artifact and seal, then staples), with the §4.5 length cap
  ahead of per-certificate shape checks — the base file's
  over-length case (21 empty objects) is what forces that
  reading, and its `expected` carries no reason code to
  distinguish the two.
- `src/jcs.rs` — the ECMAScript number layout is now complete
  (see the JCS disposition below); the float path takes its
  shortest digits from the `ryu` crate and lays them out by
  the ECMAScript rules.
- `src/keys.rs` — two helpers the chain work needs: the key id
  (first 16 characters of base64url SHA-256 of the SPKI DER,
  SPEC-001 §8.4) and the canonical-chain-key check of rev. 1.9
  §3.3 check 1.
- The harness gained a `chain` mode: digest check, then every
  case resolved in every presentation order its `orders` list
  names, compared field-by-field against `expected` — subset
  comparison for the base file (which asserts the fields it
  names), presence-and-value equality over the six compared
  fields for the revision files, per their `_readme`.

## Result — 2026-12-20 (this machine, htch-runtime)

Full raw output: `slice-3-harness-2026-12-20.txt` in this
directory (unit tests, the slice-2 regression, and all three
chain runs; every harness exit code 0).

| Set | Matched | Census | Presentations |
| --- | --- | --- | --- |
| Chain vectors, base 1.7.0 | 14 | 14 | 14/14 |
| Chain vectors, rev. 1.9.0 | 37 | 37 | 78/78 |
| Chain vectors, rev. 1.11.0 | 41 | 41 | 86/86 |
| **Total** | **92** | **92** | **178/178** |

Every case matched on every compared field — decision,
reason code, dimension, path, effective scope, revoked kid,
and (base file) leaf kid and revocation state alike. The
slice-2 suite check still stands at 71/71 in the same run,
and 13 unit tests pass (5 new: the ECMAScript layout table,
the root key id against the base file's expected paths, the
revoked certificate's fingerprint against the 1.9 file's own
`revoked_certs` entry, scope parsing and narrowing, fixture
timestamps).

One count worth recording beside the results: the chain
vectors' directory README says the 1.9 reference runs pass
"all 37, in all 91 listed orders", but the pinned file lists
78 orders (counted by the harness, and by hand from the file).
The counted file governs, as with the SPEC-008 numbers in
`SLICE-3-INPUT.md`; the gap is recorded here as a candidate
credited erratum of the same family, to be filed only when
the build reaches the door. Nothing was filed in this pass.

## The JCS exponent-form step — settled, with its evidence named

The step carried through slices 1 and 2 is **closed**. The
ECMAScript layout is implemented in full (plain decimal inside
[1e-6, 1e21), exponent form with an explicit sign outside it)
and pinned by unit tests against the sample table published
in RFC 8785 Appendix B — bit pattern by bit pattern, including
the subnormal minimum (5e-324), the largest double, 1e21
serializing as "1e+21", and the round-to-even case of the
RFC's note 4 (the double nearest 1424953923781206.25
serializes as 1424953923781206.2). One measured wrinkle: that
note-4 tie is exactly where Rust's own float rendering
disagrees with ECMAScript (it produced …6.3 on this machine);
the digit string therefore comes from the maintained `ryu`
crate, whose digit generation applies the ECMAScript tie
rule, and only the layout is this build's own arithmetic.

The seal-hash half of the step lands differently, and the
record says so plainly: the harness walked every seal input
in all three chain files — 69 artifacts — and found **zero**
numbers that reach the float path at all, and therefore zero
in exponent form. The chain seal hashes (all reproduced:
every ALLOWED verdict above depends on them) neither prove
nor break the exponent form, because no seal input exercises
it. The settlement rests on the RFC's published table, not on
the seal material; if a future vector file seals a payload
carrying an extreme number, its hash becomes the first
independent check of this code path, and the survey in the
harness will say so when it happens.

## Candidate order — the measured rule

The texts say candidate paths are tried "in
certificate-fingerprint order" without saying which
certificate's fingerprint orders a multi-hop path, or how the
comparison runs over a path. The vectors pin it further than
the prose does. The harness ran eleven readings of the rule
over both revision files (full output:
`slice-3-order-arbitration-2026-12-20.txt`):

- The case `scope_aware_first_failure_is_the_lowest_fingerprint`
  is the discriminator: two paths fail on different dimensions,
  and the reported one is the direct path's (industry). Five
  readings report the other path's dimension and fail it in
  both files: leaf-first descending, root-first ascending,
  smallest-fingerprint, leaf-certificate descending, and
  root-certificate ascending.
- Four readings pass both files in full and agree everywhere
  the vectors reach: the leaf-first fingerprint sequence
  ascending (the rule this build keeps — the closest reading
  to the texts' "ascending order", taken target-first), the
  path's largest fingerprint ascending, the leaf-adjacent
  certificate's fingerprint ascending, and parent-kid order.
- Rev. 1.11's signature tie-break is confirmed by
  `same_payload_certificates_in_every_order`: two certificates
  with one payload (one fingerprint) and different signatures,
  the target revoked — the reported failure is the corrupt
  signature's `bad_signature`, in every order, which is what
  the ascending-signature tie-break produces.

The four surviving readings can diverge on inputs the vectors
do not contain (paths that share a leaf-adjacent certificate
but diverge higher up, or whose largest and leaf-adjacent
fingerprints order oppositely). That is a candidate
specification question for the call — the call invites gaps of
exactly this shape — recorded here, filed nowhere yet.

## Where this slice is sensitive (named, per the standing rule)

- Candidate order, above: pinned to a family of readings, not
  to one. The kept rule is named in `src/chain.rs`; a future
  vector set with the discriminating shapes named there could
  re-rank it.
- Staple counting follows the base file's own case note and
  rev. 1.9 §5.5 (the root is not counted) against the base
  text's §5.5 prose, which computes the root in as always
  `unchecked` — under the prose, the full-coverage case could
  never report `staple`, and it does. The cases and the later
  text agree; the base prose is the outlier, recorded here.
- Statement-purpose outcomes keep chain vocabulary
  (RESOLVED / OUT_OF_SCOPE / …), as the files' `expected`
  shapes require. SPEC-008's mapping of statement failures to
  TESTIMONY_INVALID and its siblings belongs to the Act layer
  (slice 5); no statement case in these files exercises a
  structural chain failure, so that mapping is untested by
  this material.
- The `bad_certificate` gate is applied to the whole
  presented set, per §4.4's "the certificate set". No vector
  carries a malformed certificate off the resolved path, so
  set-wide versus path-only gating is unexercised.
- Timestamps are compared at whole-second precision (the
  parser drops fractional seconds). Every fixture time is
  whole (`.000` or no fraction); a certificate whose window
  boundary fell inside a fraction would be decided at the
  neighbouring second.
- ML-DSA appears nowhere in the chain files (every key is
  Ed25519 or P-256), so this slice neither exercises nor
  needs it. The Act files' ML-DSA census question from
  `SLICE-2.md` stands for slice 5.
- `vectors-1.12.json` (62 cases, dual classical/post-quantum
  keys) exists at the pinned commit but sits outside the
  plan's named scope for this step; whether it joins the
  build is a question for the 2027-01-15 finish check, not
  for this slice to decide silently.

## Grade evidence (rubric v1.2)

```
RUBRIC v1.2 | P974 | 2026-12-20
truth: 88 | SLICE-3.md + slice-3-harness-2026-12-20.txt + slice-3-order-arbitration-2026-12-20.txt — every claim maps to a saved harness run or a named unit test; the two places the material under-determines the text (candidate order, staple counting) are measured and named, not smoothed over
eligibility: 90 | call read firsthand 2026-12-19 (BUILD-START.md, plan); open rolling call, no bars; re-verification owed at the 2027-01-15 finish check
artifact: 60 | steps 1–3 of the plan's six stand (JCS whole including number extremes; suites 71/71; chain 14 + 37 + 41 in every listed order); revocation, the Act verifier, and CI do not exist yet
venue_proof: 10 | nothing shown at the venue; no public repository or CI run exists yet
live_route: 50 | invited pull request adding one implementations-table row, read firsthand; unexercised
competitiveness: 20 | no listing or traction; the founding seat attaches to a passing implementation, which this is not yet
readiness: 40 | weakest gates: artifact completeness (G4) and venue proof — the package cannot go to the door
headline: 40
gates: G1=pass G2=pass G3=pass G4=cap G5=pass G6=cap G7=n/a G8=pass G9=pass G10=cap G11=cap G12=n/a G13=n/a G14=n/a G15=pass
escalation: raven-only | internal build milestone grading; ChatGPT earns its place at the public-package stage (the invited PR), not on a mid-build re-weigh
```

Headline moves 30 → 40: the chain layer — the step where the
plan's named hard parts live (scope-aware selection, the
check order, the seal after selection) — is now proven whole
against the published material in every presentation order,
and the JCS step carried since slice 1 is closed. The
remaining distance is revocation, the Act verifier itself,
and CI: steps 4–6, and all of the venue-visible proof.

## Next slice (slice 4)

Plan step 4: revocation sources (SPEC-007 rev. 1.10.0) —
revocation statements and the authority rule (§5.1a: a
revocation counts only from the parent that actually
certified the key), signed lists, `as_of` — checked against
`revocation-vectors-1.10.json` (22) and then agreement on
`revocation-mutants-1.10.json` (349), both fetched at the
same pinned commit with SHA-256 checks and census-verified
the way `SLICE-3-INPUT.md` verified the Act family. After
slice 4: the Act verifier (step 5; 46 vectors, the 2
in-memory non-finite cases, 1,804 mutants — census already
verified), then CI (step 6). The call stays in Draft;
nothing is published, posted, or sent until an outside
implementation — this one — passes whole.
