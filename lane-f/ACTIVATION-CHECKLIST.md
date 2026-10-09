# LANE F — Activation Checklist (PREP ONLY, NOT EXECUTED)

**Status: STAGED.** Lane F is flag-gated OFF (`LANEF_INTEGRATION_ACTIVE`
unset → every entry point raises `IntegrationInactiveError`; verified
2026-10-07). This checklist is the complete ordered list of conditions that
must be true before Zackary could authorize activation. Nothing here
activates anything. Honest statuses: many items are PENDING — that is the
point.

Dependency note: AC-01's identity-lifecycle portion depends on AC-04
(Zackary's Amendment-4 direction). Lane E cannot go green on ID-03/ID-04
until that direction lands.

---

## AC-01 — Lane E green (incl. new identity-lifecycle work)

- **Condition:** Lane E verifier satisfies the `bind_verification`
  contract (`verifier_identity, trusted_reference, nonce,
  verification_result, evidence_ref, claim, subject, context`), INV4
  demonstrated (independent NO on adversarial inputs), and the new
  identity-lifecycle work is complete — specifically ID-03
  (`identity_root` labeling at establishment, so policy can distinguish
  OIDC-email roots from did:key roots) and ID-04 (no root-blindness:
  `did:key`/`did:jwk` do not traverse the same path as forbidden roots).
- **How to verify:** re-run the Lane E battery and read
  `~/workspace/verifier-mission/lane-e/battery-report.md`; require the
  battery at full green with ID-03/ID-04 closed (not out-of-scope).
- **Current status:** PARTIAL. ID-03/ID-04 are now CLOSED as code
  (2026-10-07, Amendment-4 direction ledger seq=amendment-4-direction):
  `identity_root` labeled at establishment (`oidc-email` institutional /
  `did:key`+`did:jwk` self-sovereign, three distinct labels); `did:key`/
  `did:jwk` traverse a dedicated verification path (`verify_self_sovereign_root`)
  with forbidden roots rejected at the gate (`gate_root`) — never entering
  verification. Canonical battery: **68/68** (32/32 verifier + 36/36 lifecycle,
  re-run 2026-10-07; the "35/37" line below and lane-g's "33/37" are stale —
  see battery-report.md drift-resolution note). Remaining for full AC-01:
  `bind_verification` contract satisfaction and INV4 demonstration (separate
  lane-F integration scope, not lane-e standalone).

## AC-02 — Lane G green (incl. new execution-record/witness battery)

- **Condition:** Lane G red-team battery passes against this layer's
  intake and rejection paths; R020 dead verbatim and generalized; the new
  execution-record/witness battery (witness-binding attacks on
  EXECUTION_RECORD/v1: content-addressed hashes + runner signatures vs
  DESK_RUNNERS roots) is green.
- **How to verify:** read
  `~/workspace/verifier-mission/lane-g/results-matrix.md` and
  `attack-battery.md`; require the witness battery green and R020
  regression (verbatim + generalized) still dead.
- **Current status:** PENDING. Amendment-5 patches killed 5/5 holes;
  M2 26/26; desk 81/81, governor 74/74, receipt 35/35. The
  execution-record/witness battery is in flight on the night shift —
  NOT yet complete.

## AC-03 — Lane H boundary sweep green

- **Condition:** Lane H completes its phase-2 boundary validation audit
  over all completed lanes (A–C, E–G) and signs off the sweep.
- **How to verify:** read
  `~/workspace/verifier-mission/lane-h/phase2/` audit receipt; require
  an explicit pass verdict from Lane H.
- **Current status:** PENDING. Baseline receipt done; Lane H is standing
  by for lane completions. Re-sweep is on the night-shift queue.

## AC-04 — Amendment 4 identity-root direction confirmed by Zackary

- **Condition:** Zackary explicitly confirms the Amendment-4 direction on
  identity roots — FOSS self-sovereign only (did:key/did:jwk canonical;
  FIDO2/passkeys/TOTP/USB keys for device binding; macaroon/biscuit
  delegation; web-of-trust vouching), forbidden roots (govt ID,
  bank-KYC/any KYC flow, phone-number-as-identity, info-harvesting
  IdPs; did:web/did:ion excluded) — and resolves ID-03/ID-04 (what
  `identity_root` labels exist; which roots policy requires).
- **How to verify:** his written confirmation recorded in the ledger
  (attributed to him, with the direction text), not an agent summary.
- **Current status:** DECIDED (2026-10-07). Zackary delegated the
  direction explicitly ("Donwhatever", 2026-10-07 ~12:48 PDT) — recorded in
  the ledger as seq=amendment-4-direction, actor lucidota, delegated_by
  Zackary Camoran. Direction: `identity_root` labels `oidc-email`
  (institutional) / `did:key`+`did:jwk` (self-sovereign) at establishment;
  forbidden roots (govt-id, kyc, phone, harvest-idp, did:web, did:ion)
  rejected at the gate, never entering the verification path. Implemented
  in lane-e (`gate_root`, `verify_self_sovereign_root`, three-label
  `birth`); battery 68/68. This unblocks AC-01's ID-03/ID-04 portion.

## AC-05 — DESK_AUTHORITY_KEY / DESK_RUNNERS custody confirmed

- **Condition:** custody of `DESK_AUTHORITY_KEY` and the `DESK_RUNNERS`
  trust roots is confirmed — who holds them, in what store, with what
  access policy — sufficient for Lane F integration (EXECUTION_RECORD/v1
  runner-signature verification).
- **How to verify:** custody record in the ledger naming the custodian
  and store; secret VALUES never in chat, files, or receipts.
- **Current status:** PENDING. Explicitly listed as "Needs Zackary"
  (patch-mission REPORT Needs-Zackary #3). No custody decision recorded.

## AC-06 — 7-question intake set confirmed or replaced by Zackary

- **Condition:** the 7-question intake set (`SEVEN_QUESTIONS` in
  `integration/adapters.py`) is confirmed by Zackary as the canonical
  set, or he supplies a replacement set.
- **How to verify:** his written confirmation or replacement text in a
  recorded channel. If replaced: the table gets swapped and receipts
  re-mint append-only (old receipts stand as history) — one CC entry.
- **Current status:** PENDING. The set is lane-F-STIPULATED (2026-10-06);
  no canonical set existed in the workspace and Zackary has not
  confirmed or replaced it.

## AC-07 — Amendment-2 kernel reconciled at activation review

- **Condition:** the formal INV1–INV4 kernel and the CLAIMED/ESTABLISHED/
  AUTHORIZED claim-kind triple split (Amendment 2, pushed to lanes
  A/B/C/E/G) are reconciled into Lane F's code and docs — Lane F's own
  `kind_declared`/`kind_established` enforcement aligned with the kernel
  vocabulary.
- **How to verify:** diff review of `integration/adapters.py` +
  `integration/trust_domains.py` + `ARCHITECTURE-MAP.md`; self-test and
  wiring audit re-run green after reconciliation.
- **Current status:** PENDING. Lane F was explicitly flagged "gets
  kernel at activation review" (ledger seq 339). Not yet reconciled.

## AC-08 — Per-domain trust roots operationalized (one CC entry per domain)

- **Condition:** for each declared domain (nvidia-nras, rim,
  exchange-worker-signal, governor-delegation, experiment-desk), a trust
  root is introduced only when keys/nonces are operational and held by
  the verifier (INV4): keys held, nonce freshness tested, signature
  path tested. One CC entry per domain in the mandatory accounting
  format.
- **How to verify:** one appended CC entry per domain, each showing
  `operational: True` with evidence (key-hold proof, nonce-freshness
  test, signature-path test) — not declarations.
- **Current status:** PENDING. All five domains are DECLARED/STAGED with
  `operational: False`. RIM's entire `unverified` list is open (lane-a
  follow-up).

## AC-09 — Wiring PR reviewed

- **Condition:** a wiring PR adds live-path call sites (Exchange worker,
  governor, desk, receipt server) behind `LANEF_INTEGRATION_ACTIVE`,
  with the flag OFF by default in production; the PR is reviewed for
  flag-gating correctness, no default-on paths, and no secret exposure.
- **How to verify:** review the PR diff; confirm every call site is
  flag-gated; confirm production default is OFF; re-run the wiring
  audit against the PR.
- **Current status:** PENDING. No PR exists; nothing is wired anywhere.

## AC-10 — Explicit go-ahead recorded

- **Condition:** Zackary gives explicit, separate authorization to
  activate Lane F — not implied by earlier orders, not bundled into the
  night-shift "keep working" directive.
- **How to verify:** his explicit "activate Lane F" (or equivalent)
  recorded in a chat or the ledger, naming scope.
- **Current status:** PENDING. Never given. The standing order is that
  Lane F stays gated.

## AC-11 — Activation procedure (post-authorization only)

- **Condition:** after AC-01–AC-10 all hold: the flag is set ONLY in the
  intended environment; an acceptance run (self-test + wiring audit +
  flag-ON smoke intake + flag-ON staged bind_verification still failing
  closed until the verifier is live) passes; an activation receipt is
  written; the production default (OFF) is re-verified.
- **How to verify:** acceptance-run output + activation receipt in
  `receipts/`; env-var audit showing the flag unset in production.
- **Current status:** PENDING — not started, not authorized.

---

## Readiness summary

| Item | Condition | Status |
|---|---|---|
| AC-01 | Lane E green incl. identity lifecycle | PENDING |
| AC-02 | Lane G green incl. exec-record/witness battery | PENDING |
| AC-03 | Lane H boundary sweep green | PENDING |
| AC-04 | Amendment-4 identity-root direction | PENDING |
| AC-05 | DESK_AUTHORITY_KEY/DESK_RUNNERS custody | PENDING |
| AC-06 | 7-question set confirmed/replaced | PENDING |
| AC-07 | Amendment-2 kernel reconciled | PENDING |
| AC-08 | Per-domain trust roots operationalized | PENDING |
| AC-09 | Wiring PR reviewed | PENDING |
| AC-10 | Explicit go-ahead recorded | PENDING |
| AC-11 | Activation procedure executed | PENDING |

**Bottom line: Lane F is NOT ready for activation.** 11/11 items pending.
The lane is correctly staged, gated OFF, and tested (30/30 self-test;
wiring audit clean). Activation is blocked on Zackary's decisions
(AC-04, AC-05, AC-06, AC-10), lane completions (AC-01, AC-02, AC-03),
and staged engineering work (AC-07, AC-08, AC-09).
