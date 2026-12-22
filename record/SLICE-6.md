# NOMOS verifier — slice 6 record, local half, 2026-12-22

Project: `~/workspace/hf-601/tools/nomos-verifier/` (our own code,
MIT). Owner: HF FOLLOWUP lane. Plan step 6 of 6: CI. Prior
records: `SLICE-5.md` (Act vectors 48/48; mutants 1,715 of 1,804
derived in agreement, 42 disagreements of one shape, 47
underived), `FILING-NOTE-2026-12-21.md` (the call's bar, read
firsthand from the call page).

## The bar this slice answers

The call page (re-read firsthand today, 2026-12-22, version of
2026-11-20, unchanged) states item 4 in its own words: "A
workflow in your repository that fetches the vector files at a
pinned commit, checks their SHA-256 and fails on any
disagreement. The green run is the evidence." Only a build that
also meets items 1–3 (all 46 Act vectors, the chain vectors
including order independence, every derived mutant) then opens
the pull request adding one implementations-table row.

## What was assembled (repo shape, local; nothing published)

- `.github/workflows/verify.yml` — the workflow: checkout,
  stable Rust, the fetch step, then the one-run suite.
- `ci/fetch-vectors.sh` — fetches the eight vector files from
  `github.com/nomos-spec/spec` at the pinned commit
  `9be5dd1aed86331f5435e15e171a2d6d0defdd42` (upstream path →
  local name mapping per the slice records) and verifies every
  file against the manifest; exits non-zero on any fetch error
  or digest disagreement.
- `ci/vectors.sha256` — the SHA-256 manifest: the eight digests
  recorded at fetch time in BUILD-START.md and SLICE-3/4/5,
  re-verified against the files on disk today before the run.
- `ci/run-all.sh` — the one run: digest check, release build,
  unit tests, then every harness family in plan order (suite;
  chain 1.7, 1.9, 1.11; revocation vectors and mutants; Act
  vectors; Act mutants). Every step runs even if an earlier one
  fails; the run exits non-zero if any step disagrees.

## The run, 2026-12-22 (this machine, htch-runtime)

The fetch step ran live against upstream first: all eight files
fetched fresh at the pinned commit, all eight digests matching
the manifest. Then `ci/run-all.sh` end-to-end; raw output saved
at `slice-6-ci-run-2026-12-22.txt` (848 lines).

| Step | Result |
| --- | --- |
| vector digests | OK — 8/8 match the manifest |
| build (release, locked) | OK |
| unit tests | 14 passed, 0 failed |
| suite | 71/71 matched |
| chain 1.7 | 14/14 cases, 14/14 presentations |
| chain 1.9 | 37/37 cases, 78/78 presentations |
| chain 1.11 | 41/41 cases, 86/86 presentations |
| revocation vectors | 22/22 matched |
| revocation mutants | 349/349 matched |
| Act vectors | 46/46, plus constructed non-finite 2/2 |
| Act mutants | **1,715 passed, 42 failed, 47 underived — step FAILED** |

Run result: exit 1, failing step Act mutants only. That is the
CI behaving exactly as the call's bar requires — it fails on
the disagreement that exists — and it is not a green run. No
filing was made; the repository is not published; the green
run the call accepts as evidence does not exist yet.

## What the remaining mutant work needs, named precisely

From today's run, per kind (52 kinds in the file):

- **42 disagreements, all the widen shape:** `widen_cert_0`
  41 failed (5 passed), `widen_cert_4` 1 failed (45 passed) —
  widening the sealing certificate (index 0 in the standard
  pool; the sealing certificate in the tree pool) is expected
  to fail as ISSUER_NOT_RECOGNIZED / `bad_signature`. Under
  the §3.2 payload the vectors themselves verify —
  {parent_kid, child_kid, child_public_key_pem}, scope
  unsigned and unfingerprinted — no scope-only change can
  break that certificate's signature. What would arbitrate:
  a specification text or vector revision that names how a
  scope change on the sealing certificate is treated, or the
  credited-errata channel the call itself offers for exactly
  this shape ("a question the text cannot answer is a gap in
  the specification"). The reading is recorded open in
  SLICE-5.md, not smoothed over.
- **47 underived, two kinds:** `change_param_loan_purpose`
  46, `change_param_terms` 1. The replacement value is
  determined by neither the kind name nor any digest in
  either file; SLICE-5's exhaustive search (every string in
  both vector files, case and case-transform variants, key
  renames, non-string values) found no candidate that
  reproduces a digest-carrying mutant's expected `act_digest`.
  What would close them: a stated rule for the replacement
  value in a future text, or a digest-carrying mutant of
  either kind from which the value can be pinned.

Everything else in the mutant file agrees: the remaining 50
kinds pass whole (1,715 mutants).

## State and next

Slice 6's local half stands: the CI machinery the call asks
for exists in repo shape and has run end-to-end, with the
fetch step proven live against the pinned commit. The slice's
public half — the repository published with this workflow and
a green run in it — waits on the mutant remainder above,
because a published red run is not the evidence the call
names, and the implementations-table row is filed only when
the bar is met in full. Both remainders ride to the
2027-01-15 whole-build finish check on P974, named as open
readings; if a text or vector that arbitrates either appears
before then, the readings are revisited firsthand.

Grade: headline holds at 50 (rubric v1.2). The passing bar —
full mutant agreement, proven by a green CI run in the
implementation's own repository — is unmet in the same two
respects as at slice 5; what moved is that the CI half of the
bar is now assembled and measured instead of unbuilt, so the
remaining distance is exactly the mutant remainder plus
publication.
