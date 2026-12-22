# NOMOS filing note — P974 (2026-12-21, HF FOLLOWUP lane)

Status: HELD on the call's own bar. No filing was made in this pass.

The owner's ruling of 2026-12-21 ("Yes, filings go as they clear")
lifted the lane's January 15 hold for this class, so the route was
re-read fresh the same day: the call page
(https://www.computableauthority.com/call-for-implementations,
version of 2026-11-20, crawled 2026-12-22 00:35 UTC) states the
passing bar in its own words:

1. All 46 Act vectors.
2. The chain-of-trust vectors, including order independence.
3. **Every derived mutant** (1,804).
4. **In your own CI** — a workflow in the implementation's repository
   that fetches the vector files at a pinned commit, checks their
   SHA-256 and fails on any disagreement. "The green run is the
   evidence."

Only then: "open a pull request that adds one row to the
implementations table: your repository, language, licence and the
link to the green run."

Where this build stands against that bar (SLICE-5.md): items 1 and 2
pass in full; item 3 does not — mutant agreement stands at 1,715 of
1,804 derived mutants in full agreement, with 42 disagreements all of
one documented open reading (widening the sealing certificate is
expected to break its signature, a reading the prose does not name)
and 47 underived; item 4 (CI, slice 6) is not yet built.

The call's route therefore requires the completed pass. Filing now
would present the build as something it is not. The filing waits
until the mutant agreement is full and the CI run is green; the
implementations-table row is then the one change, opened as the call
invites. Next: slice 6 (CI) and the mutant work, toward the
2027-01-15 whole-build finish check.
