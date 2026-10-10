# AUDIT-APPLICATION.md

**Repository:** `~/workspace/verifier-mission`
**Date:** 2026-10-10
**Auditor:** brutal-audit rollout slice 7/8 (parent orchestrator)
**Repo type:** Python multi-lane verifier mission (lanes a–h)

**Labels:** `PROVEN` = established by document inspection this pass only;
`UNKNOWN` = not established now; `DISPROVEN` = contradicted by repo
evidence; `INSTANCE-ONLY` = proven for the exact run only. No re-attack
was performed today; no `PROVEN/FIXED` status is assigned to any fix
claim.

## Disposition table

| R | Disposition | Label |
|---|---|---|
| R-1 | Fix/verification claims in lane REPORTs and DOGFOOD-REPORTs are instance-only until a dedicated re-attack wave signs off | INSTANCE-ONLY (`PROVEN` exact battery only; `UNKNOWN` for new variants) |
| R-2 | lane-d INV1-4 and lane-a `q_does_not_establish` are honest bounds; other lanes queued | PARTIAL (lane-d/lane-a `PROVEN`; b/c/e/f/g/h `QUEUED`) |
| R-3 | No hash-chained log in repo | N/A |
| R-4 | No repo-level backlog doc; lane-d `UNTESTED-LIVE.md` carried as backlog seed | `QUEUED` (gap list `PROVEN`; repo triage `UNKNOWN`) |
| R-5 | No signature/denylist/strip games in this repo | N/A |
| R-6 | Named consumers found for lane-a, lane-e, lane-g detectors; per-lane confirmation queued | PARTIAL (indicated consumers `PROVEN`; full confirmation `UNKNOWN`) |
| R-7 | Property vs change-detection policy stated; tests recorded-not-rerun | POLICY STATED; current-run result `UNKNOWN` |
| R-8 | `PROVENANCE.md` added today; honestly-unsigned declaration | CONFORMANT (`PROVEN` by document inspection) |
| R-9 | `VERDICT-SCHEMA.md` added today; frozen enum + `SUPERSEDED-BY-BYPASS` | CONFORMANT for lane-d (`PROVEN`); other lanes `QUEUED` |
| R-10 | Same-motion receipt/verdict writing conformant; uncommitted `verdicts.jsonl` flagged | CONFORMANT by inspection; uncommitted content provenance `UNKNOWN` |
| R-11 | Explicit UNKNOWN list maintained | `UNKNOWN` items listed below |
| R-12 | `TEE-SURVEY.md` external claims unsourced; own-run citations conformant | PARTIAL (own-run `PROVEN`; TEE-SURVEY `UNVERIFIED`) |

No finding in this pass is `DISPROVEN`.

## R-1 — Fix-verification instance-only

All lane `REPORT.md` / `DOGFOOD-REPORT.md` fix claims are instance-only:
they cover the exact battery inputs run, on the recorded date, against
the recorded tree. Promotion to class-level requires a dedicated
re-attack wave with probe variants (not replays), recorded in a
follow-up report. No re-attack was run today.

The one-book rule: if a later probe bypasses an ESTABLISHED verdict,
the original receipt is preserved and annotated `SUPERSEDED-BY-BYPASS`
with a link to the defeating probe — see `VERDICT-SCHEMA.md`.

## R-2 — Honest bounds

lane-d's INV1–INV4 and lane-a's per-receipt `q_does_not_establish` lists
are the honest-bounds pattern: each names what the verifier does NOT
prove in the same motion as the claim. This is exemplary and should be
adopted by lanes b/c/e/f/g/h (QUEUED).

## R-3 — Out-of-band head

N/A — no hash-chained log in this repo. No tamper-evidence claim is
made for any receipt store here.

## R-4 — Backlog triage

No repo-level backlog doc exists. lane-d's `UNTESTED-LIVE.md` is an
honest gap list and is carried as the backlog seed (QUEUED with budget,
not HIGH). Adopting `q_does_not_establish`-style bound declarations in
the remaining lanes is QUEUED.

## R-5 — Signature games

N/A — no signature/denylist/strip games in this repo.

## R-6 — Detector consumers

lane-a's invariants and EAT verification feed verdict outputs consumed
by downstream lanes and reports; lane-e's identity-lifecycle attacks
feed its battery-report; lane-g's attack batteries feed their battery
reports. No orphan detector was found in this pass; per-lane consumer
confirmation is QUEUED for the second sweep.

## R-7 — Property vs change-detection tests

Policy: lane-d's invariant tests and the lane batteries are property
tests (security invariants stated without implementation terms). Their
expectations must never be rewritten to match a behavior change without
adversarial sign-off. Change-detection tests, where they exist, must be
explicitly labeled as such.

## R-8 — Unsigned provenance

`PROVENANCE.md` (added today): all lane receipts honestly-unsigned.
`sha256` binds the file to its bytes, not to an author, key, or commit.
Verification = re-run the lane against the recorded tree. lane-e's
`.receipt_key` (0600) is a local signing artifact under review, not a
published authority.

## R-9 — Frozen schema

`VERDICT-SCHEMA.md` (added today): lane-d's verdict enum
`{CLAIMED, ESTABLISHED, STALE, REJECT, SKEW, UNKNOWN}` is frozen;
`AUTHORIZED` is a separate policy-layer output, never a verifier
verdict; `SUPERSEDED-BY-BYPASS` is the reversal status. Other lanes'
receipt formats should declare their schema or adopt this one (QUEUED).

## R-10 — Record-keeping

Verdicts and receipts are written in the same motion as the events
(`ts` UTC on every record) — conformant. NOTE: `lane-d/receipts/
verdicts.jsonl` has UNCOMMITTED changes in the working tree from an
earlier session, not from this pass. Left untouched per the commit-only-
own-files rule; flagged for the lane owner. Its provenance is UNKNOWN.

## R-11 — UNKNOWN list

- lane-e `.receipt_key`'s intended authority model and review state.
- lane-c boundary-assessment claims vs the current environment.
- The uncommitted `verdicts.jsonl` changes' provenance and intent.
- Per-lane detector→consumer confirmation (R-6 second sweep).
- Whether the 112/112 + 5/5 test counts still hold on the current tree
  (recorded-not-rerun).

## R-12 — No unsourced footnotes

lane-a's `TEE-SURVEY.md` makes claims about external TEE systems —
UNVERIFIED until source-linked; do not cite forward. Lane REPORTs cite
their own measured runs — conformant.

## Changes made today

1. Added `PROVENANCE.md` (R-8: honestly-unsigned declaration).
2. Added `VERDICT-SCHEMA.md` (R-9: frozen enum + SUPERSEDED-BY-BYPASS).
3. Added this `AUDIT-APPLICATION.md`.
4. No code changes; no test runs today.

## Commits

- `e552335` (brutal-audit: R-8 PROVENANCE.md + R-9 VERDICT-SCHEMA.md + AUDIT-APPLICATION.md)

## Test counts

- 112/112 + integration 5/5 per the prior commit message
  (2026-10-07 era) — recorded-not-rerun in this pass. Label: NOT-RUN.
- No tests were executed by this pass.

## Wont-fix / backlog triage

- lane-d `UNTESTED-LIVE.md` — honest gap list, QUEUED with budget.
- `q_does_not_establish` adoption in lanes b/c/e/f/g/h — QUEUED.
- lane-a TEE-SURVEY sourcing — QUEUED (UNVERIFIED until done).
- No standing HIGHs carried; nothing declared wont-fix today.
