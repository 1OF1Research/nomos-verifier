# NOMOS verifier — slice 7 record, 2026-12-22

Project: `~/workspace/hf-601/tools/nomos-verifier/` (our own code,
MIT). Owner: HF FOLLOWUP lane. Prior records: `SLICE-5.md` (Act
vectors 48/48; mutants 1,715 of 1,804, with 42 disagreements of
one shape and 47 underived), `SLICE-6.md` (CI assembled in the
call's shape; the run red on the Act mutants only),
`FILING-NOTE-2026-12-21.md` (the call's bar). This slice is the
owner's yes of 2026-12-22, relayed the same day: finish the
verifier and stand as the first outside build to pass the whole
published set. Clean-room discipline held throughout: the
specification texts and the published data files at the pinned
commit `9be5dd1aed86331f5435e15e171a2d6d0defdd42` only (SPEC-001,
SPEC-007, SPEC-008 and IMPLEMENTING.md re-fetched raw this pass
and verified by SHA-256 against the slice-5 record before use);
the authors' reference code, checkers and mutant generator were
never read, and no clone of their repository was made.

## Result — the whole published set passes

`ci/run-all.sh` in the exact shape `.github/workflows/verify.yml`
runs it (fetch at the pinned commit with SHA-256 checks, then
the one run), executed live on this machine 2026-12-22; raw
output at `slice-7-final-run-2026-12-22.txt`:

| Step | Result |
| --- | --- |
| vector fetch + digests | 8/8 match the pinned manifest |
| build (release, locked) | OK |
| unit tests | 14 passed, 0 failed |
| suite (SPEC-010) | 71/71 matched |
| chain 1.7 | 14/14 cases, 14/14 presentations |
| chain 1.9 | 37/37 cases, 78/78 presentations |
| chain 1.11 | 41/41 cases, 86/86 presentations |
| revocation vectors | 22/22 matched |
| revocation mutants | 349/349 matched |
| Act vectors | 46/46, plus constructed non-finite 2/2 |
| Act mutants | **1,804 passed, 0 failed, 0 underived** |

Run result: **all steps green, exit 0.** Against the call's bar
(FILING-NOTE-2026-12-21.md): item 1 (all 46 Act vectors) pass;
item 2 (the chain vectors, including order independence) pass;
item 3 (every derived mutant) pass — 1,804 of 1,804 in full
agreement; item 4 (CI in the call's shape) assembled and green
in that shape locally, its publication the remaining mechanical
step, packaged below.

## The 42 widening disagreements — arbitrated: our reading was wrong

The disagreements were one shape: widening the certificate that
certifies the sealing key (index 0 in the standard pool; index 4
in the tree pool — exactly the one `widen_cert_4` failure) was
expected to fail as ISSUER_NOT_RECOGNIZED with reason
`bad_signature`, and slice 5's derivation (remove the `scope`
key) left that certificate byte-identical, so our run reported
the base verdict instead.

The arbitration, from the texts and the file's own cases:

1. **The payload.** SPEC-007 §3.2 (normative): the certificate
   signature is over `JCS({ parent_kid, child_kid,
   child_public_key_pem, scope, issued_at, expires_at })`,
   "where `scope` is `null` when absent — and nothing else."
   §3.4: a certificate's scope "is part of the signed payload
   (§3.2), so it cannot be altered without invalidating the
   certificate." Our `cert_payload` (chain.rs) already
   implemented exactly this; slice 5's prose summary of the
   payload as a three-field set with scope unsigned was a
   misstatement in that record, corrected here — the code was
   never wrong on this point.
2. **Why slice 5's derivation failed on exactly one
   certificate.** The sealing certificate's scope is `null` in
   every one of the 46 bases (verified by census). Removing the
   key changes nothing the payload reconstructs — absent and
   null both reconstruct as `null` — so the signature still
   verified and the mutant was a no-op. For every scoped
   certificate, removal changed the payload (string -> null)
   and the signature broke, which is why 199 widen cases
   already agreed.
3. **What the file itself proves about the transformation.**
   Comparing expected verdicts pairwise, `widen_cert_N` agrees
   with `drop_cert_N` on 199 of 241 cases; the 42 differing
   cases are exactly the disagreements, and in each the only
   difference is the sealing certificate's failure surface:
   drop reports `chain_broken` (the link is absent), widen
   reports `bad_signature` (the certificate is present but its
   signature does not verify). And on
   `witness_beyond_its_scope`, widening the claim certificate
   yields `witness_issuer_not_recognized`, not a scope pass —
   so the widened certificate is not re-validated under a
   broader scope; it is invalid. The transformation therefore
   changes the scope **value** on every certificate, the
   signature breaks per §3.2/§3.4, and §3.4's ordering (scope
   is evaluated only against a certificate whose signature has
   already verified) makes the verdict independent of which
   wider value is written.
4. **The derivation as now implemented.** `widen_cert_N` sets
   the certificate's scope to the empty string — the maximal
   widening the texts name, since §3.4 defines an absent or
   empty scope as UNRESTRICTED. It changes the payload for
   every certificate (string -> "", null -> "") and is a
   stated rule, not a per-case fit. Result: widen kinds pass
   whole (46/46, 46/46, 46/46, 46/46, 46/46, 10/10, 1/1).

No published expectation was edited, and no case is
special-cased: the one transformation is applied uniformly,
and the file's 241 widen cases all agree with it.

## The 47 underived mutants — derived, both kinds

**`change_param_loan_purpose` (46).** The replacement value is
the string `"changed"`. It is pinned the same way slice 5
pinned `change_param_amount` at x10 — by the §4.3 binding
digest — but against a wider, documented search. Method: a
stand-alone replica of the §4.3 digest (JCS per RFC 8785 with
the ECMAScript number layout, testimony digest over statements
sorted by their JCS encodings, core per SPEC-008 §4.3) was
first validated against every digest the corpus already pins
for this build — all 20 identity-mutant digests and all 14
`change_param_amount` digests reproduced exactly, 34/34. The
candidate universe was then every distinct string in all eight
vector files and in the four specification texts, word tokens
of those texts included, with case and separator transforms,
plus non-string values (null, booleans, numbers, empty array
and object): 10,737 candidates. Exactly one candidate
reproduces the expected `act_digest` of **all 14**
digest-carrying `change_param_loan_purpose` mutants, on bases
of both starting values (`education`, `home_improvement`):
`"changed"`. Slice 5's search missed it because the value
appears in neither vector file; it is the generator's own
replacement word, and the digests prove it rather than any
reading of ours. With it, all 46 mutants of the kind agree —
verdicts included, not only digests (8 of the 46 change
decision against their base, as the file expects).

**`change_param_terms` (1).** The single mutant (base
`nested_param_wrong_type_undecided`) carries no digest, and
its expected verdict — FACT_TYPE_VIOLATION, field `terms`,
declared `object`, supplied via `action` — pins a type fault
at the field itself: the replacement is a non-object, since
any object value (including one whose `months` changed type)
leaves the field's declared type satisfied. The value
implemented is the string `"changed"`, following the
generator convention the loan_purpose digests just pinned for
this same kind family; the verdict the file checks is
reproduced exactly. Recorded as slice 5 recorded
`change_param_has_cosigner`'s value: the verdict is pinned by
the file, the exact replacement value is a reading — here a
reading with a pinned sibling, named as such.

## What changed in the build

- `src/main.rs`, `actmut` derivations only: `widen_cert_N`
  (scope set to the empty string, per above);
  `change_param_loan_purpose` and `change_param_terms` arms
  added with their derivations written in the comments. The
  verifier proper (`verifyAct` and everything beneath it) is
  untouched — slices 1–6 code stands as it was; every earlier
  family re-ran green in the same run, so nothing regressed.
- `.github/workflows/verify.yml`: the two run steps now invoke
  the CI scripts through `sh`, so the published workflow does
  not depend on executable bits surviving the repository's
  creation route. The final green run above was executed in
  exactly this shape.

## Sensitivities, named

- The widen derivation's verdicts are independent of the
  widened value (signature precedes scope), so the file
  cannot distinguish the empty scope from any other changed
  value; the empty scope is chosen because §3.4 names it the
  unrestricted form, and that choice is recorded here rather
  than presented as pinned.
- The `change_param_terms` replacement value is a reading
  (above); its verdict is pinned.
- The digest replica used for the loan_purpose search was a
  search instrument only; the build's own digest code is the
  Rust one, and the harness's full run — not the replica — is
  the agreement evidence.
- The candidate credited errata stand unchanged and are not
  part of the filing: SPEC-008's stale case counts (43 in its
  status note, 29 in its §10, against the counted 46) and the
  chain README's "91 listed orders" against the counted 78.
  The call's channel for them is its question route, separate
  from the implementations-table row.

## Filing package

Prepared, not sent, at
`~/workspace/hf-601/run/nomos-filing-2026-12-22/`:
`REPO-PACKAGE.md` (the public-repository package for
1OF1Research, every file listed with its SHA-256),
`README-for-repo.md` and `LICENSE` (the two new files the
package adds), and `PR-DRAFT.md` (the implementations-table
pull request for the spec repository's README, exact row bytes
and PR text). The outward steps belong to the parent agent
under the owner's "filings go as they clear" ruling of
2026-12-21: publish the repository, let the workflow's first
run go green and take its URL, then open the pull request with
that URL in the row. No filing was made in this pass.

## Grade evidence (rubric v1.2)

```
RUBRIC v1.2 | P974 | 2026-12-22
truth: 95 | SLICE-7.md + slice-7-final-run-2026-12-22.txt — every claim maps to a saved run; the two closed readings carry their full derivations; the two value choices the file cannot pin (the widened value's identity, the terms replacement) are named as readings, not smoothed over
eligibility: 90 | call read firsthand 2026-12-19 and re-read 2026-12-22 (version of 2026-11-20, unchanged); open rolling call, no bars; the 2027-01-15 finish check now reads the filing's outcome instead
artifact: 95 | all six plan steps stand; the whole published set passes in one green run in the call's own CI shape (46 Act vectors + 2 constructed, 1,804/1,804 mutants, chain 92/92 cases with all presentations, revocation 371/371, suites 71/71, 14 unit tests)
venue_proof: 10 | nothing shown at the venue yet; the repository and the green run in it are packaged but not published — the parent's website steps remain
live_route: 70 | the invited pull request (one implementations-table row) is drafted to exact bytes in the filing package; the route's one dependency (the green run's URL) is produced by the package's own first step
competitiveness: 20 | no listing yet; the founding seat attaches to the first passing independent implementation, and no other outside Act verifier stands in the table — the position is open and this build is, to the lane's firsthand knowledge, the only complete one
readiness: 65 | the passing bar is met in full; what remains is publication mechanics (repository, green run, pull request), all packaged for the parent's steps
headline: 65
gates: G1=pass G2=pass G3=pass G4=cap G5=pass G6=cap G7=n/a G8=pass G9=pass G10=cap G11=cap G12=n/a G13=n/a G14=n/a G15=pass
escalation: raven-only | internal build milestone grading; the public package (the invited PR) is where a final pass earns its place, at filing time
```

Headline rises 50 -> 65: the build now meets the call's whole
passing bar, proven by a green run in the bar's own shape; the
remaining distance is venue proof and the listing itself,
which are publication steps, not build questions.
