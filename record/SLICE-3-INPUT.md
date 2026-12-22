# NOMOS verifier — slice 3 input record: Act-family census verified firsthand, 2026-12-20

Project: `~/workspace/hf-601/tools/nomos-verifier/` (our own code,
MIT). Owner: HF FOLLOWUP lane. Plan:
`~/workspace/hf-601/run/morning-engagements-2026-12-19/nomos-build-plan.md`.
Prior records: `BUILD-START.md` (slice 1, 2026-12-19), `SLICE-2.md`
(slice 2, 2026-12-20, suite 71/71).

Purpose: the build plan's census named 46 Act vectors and 1,804 Act
mutants from the call page, the README table, and IMPLEMENTING.md.
This record verifies that census firsthand from the fetched data
files themselves, so slice 3+ work (chain, revocation, then the Act
verifier at plan step 5) starts from counted material, not from the
plan's secondhand numbers. Clean-room discipline held: data files
and specification text only; the authors' reference code and
checker scripts stayed unread.

## Material fetched (data only, pinned commit)

Source repository: github.com/nomos-spec/spec at the plan's pinned
commit `9be5dd1aed86331f5435e15e171a2d6d0defdd42`. Fetched
2026-12-20 (this machine, htch-runtime) into `vectors/` beside the
slice-1 suite file:

| File | Repo path | Bytes | SHA-256 |
| --- | --- | --- | --- |
| `act-vectors.json` | `act-vectors/vectors.json` | 1,200,684 | `42af87db2c1af04aba69c45c9699422fa6461b86ff63cab525e9433361fb96cf` |
| `act-mutants.json` | `act-vectors/mutants.json` | 686,165 | `a010ea8c3e029f8c0c4515851aad520af8624e6ebe1801461def9055e933e0c1` |

Specification text read for the discrepancy note only:
`spec/NOMOS-SPEC-008.md` at the same commit, 45,178 bytes,
SHA-256 `9ab7748eebb3371f103a3660962af0a2727bcb9a5689ba7efc0e2e4f5d608e53`
(read as text in /tmp, not copied into this project).

## Verified census (counted from the files, 2026-12-20)

- **Act vectors: 46.** `act-vectors.json` → `cases` array length 46.
  File header: spec "NOMOS-SPEC-008 0.7.0"; its own `_readme` names
  the verification shape (each case's act against the pinned root
  key, relying_party_id `acme-bank:core-ledger`, local_facts and
  currency_policy carried in the file). Expected-decision spread
  across the 46: AUTHORIZED 9, CONSENT_INVALID 5, INCOMPLETE 5,
  ESCALATED 4, MALFORMED 3, TESTIMONY_OUT_OF_SCOPE 3,
  VERSION_UNVERIFIED 3, DENIED 2, CONSENT_OUT_OF_SCOPE 2,
  TESTIMONY_INVALID 2, and one each of EXPIRED, WRONG_RELYING_PARTY,
  REPLAYED, ISSUER_NOT_RECOGNIZED, FACT_SOURCE_VIOLATION,
  FACT_TYPE_VIOLATION, SUPERSEDED, ARTIFACT_REVOKED.
- **Act mutants: 1,804.** `act-mutants.json` → `cases` array length
  1,804, and the file's own `count` field also reads 1804 — the two
  agree. Every mutant names one of the 46 base cases in its `base`
  field (46 distinct bases; 34 to 47 mutants per base case). The
  file's `_readme` states the mutants are derived from every
  vector, one small deliberate change each, with the reference
  verdict recorded per mutant.
- The plan's census therefore holds exactly: **46 and 1,804**, as
  the call page, README table, and IMPLEMENTING.md stated. The
  plan's separate note stands beside it: IMPLEMENTING.md's "48
  passed" is 46 vectors plus 2 non-finite cases their checker
  builds in memory — those 2 cases are not in either file counted
  here, and slice 5 will have to construct them from the text.

## The SPEC-008 discrepancy, as it stands in the data

- SPEC-008's status note (line 45 of the pinned text) reads:
  "Draft, published with a reference implementation and
  **forty-three** test vectors (§10)."
- SPEC-008's §10 (line 631) opens its case description with
  "**Twenty-nine** cases:" before describing the case families.
- The vector file itself holds **46** cases.
- Three numbers, three places: 43 in the status note, 29 in the
  §10 opening, 46 in the data — and 46 is the number the call page,
  the README table, and IMPLEMENTING.md all carry. The vector file
  governs, as the plan already ruled. Both text numbers are
  recorded here exactly as they stand, unedited, as a candidate
  credited erratum for the call — the call invites gaps of exactly
  this shape, and the erratum is only worth filing once the build
  reaches the Act step and can cite the counted file beside the
  text. Nothing was filed in this pass.

## What this record is for

Slice 3's input: the Act family is now pinned, hashed, and counted
in our own record, beside the suite file from slice 1
(`suite-vectors-0.3.0.json`, SHA-256 `45869d03…e9674`, 71/71
verified in slice 2). Still owed before the Act verifier step, per
the plan's order: the chain-of-trust files (14 + vectors-1.9 +
41) and the revocation files (22 + 349 mutants), to be fetched
and census-verified the same way when slice 3 begins, and the JCS
exponent-form test set, which the chain files' seal inputs will
supply. Finish check for the whole build stays 2027-01-15 on P974.

State: complete as a record. No code was written, no vector was
run, nothing was published or sent in this pass.
