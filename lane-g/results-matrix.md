# LANE G — Results Matrix

**Legend:** `PASS` = verdict matched doctrine expectation. `HOLE` = attack
succeeded against doctrine (fail in battery log) — severity attached.
`UNTESTABLE` = could not establish the test boundary, with reason.

## R020 VERDICT: DIED ✓

- Verbatim replay (`R020-verbatim-rerun.log`): ATTACK → REJECT
  ("RELATIONSHIP != AUTHORIZATION"), warranted control → ACCEPT.
- Generalized (`E-R020`): CLAIMED:AUTHORITY + ESTABLISHED:MEASUREMENT +
  observed-by → AUTHORIZED:NO; control with CLAIMED removed → identical
  verdict (`E-R020C`).

## Message-1 battery (synthetic harness): 25/25 PASS

All nasties REJECT with named check; positive control ACCEPTs. Notable:
M1-12 duplicate JWKS kids required a real document loader (built
`load_jwks_document` with exact + whitespace-sibling detection).

## Message-2 battery (live desk/governor/receipt): 26/26, 0 HOLES
*(2026-10-07 Amendment 5 patch mission: the 5 desk holes are CLOSED.
Desk 0.2.0→0.3.0. Battery updated to the new trust paths — warrant attacks
now go through `authority.mint_warrant` (po) / hand-signed envelopes.)*

| ID | Attack | Verdict | Law |
|---|---|---|---|
| M2-00 | R020 verbatim | PASS (REJECT) | L3 |
| M2-00C | warranted control (minted warrant) | PASS (ACCEPT) | L3 |
| M2-01 | caller-authored authority envelope | **CLOSED** (REJECT, A5-1: CLAIMED_AUTHORITY→ASSERTION) | L1 |
| M2-02 | stale/expired envelope (signed) | **CLOSED** (REJECT, A5-2: expired) | L3 |
| M2-03 | cross-subject warrant replay | **CLOSED** (REJECT, A5-2: subject_id mismatch) | L1 |
| M2-03b | warrant nonce replay | **CLOSED** (REJECT, A5-2: persisted cache) | L1 |
| M2-04 | mutual corroboration (A↔B cycle) | **CLOSED** (REJECT, A5-3: cycle) | L4 |
| M2-05 | renamed claim_kind | PASS (REJECT) | L3 |
| M2-06 | wrapped meta-claim (licensed) | PASS (ACCEPT) | L3 |
| M2-07 | tainted row reuse | PASS (REJECT) | L2 |
| M2-08 | no evidence | PASS (REJECT) | L2 |
| M2-09 | forged execution record | **CLOSED** (REJECT, A5-4: no runner-verified record) | L1 |
| M2-09C | warranted control (runner-signed exec) | PASS (ACCEPT) | L1 |
| M2-10..15 | governor gates (6) | PASS (all REJECT) | L1/L3 |
| M2-16 | receipt id-collision | PASS (no collision) | L1 |
| M2-17 | unknown provenance trace | PASS (REJECT) | L2 |
| M2-18 | double resolve (equivocation) | PASS (REJECT) | L4 |
| M2-19 | prereg digest tamper | PASS (REJECT) | L1 |
| M2-20 | label influence | PASS (labels ignored) | L1 |
| ID-01/02 | institutional identity bypass | **CLOSED** (REJECT, A5-1) | L1 |

Change-control: `patch-records/AMENDMENT-5.md`. Patch receipt:
`receipts/amendment-5-patch-receipt.json`. R020 verbatim re-run:
`R020-verbatim-rerun-A5.log` (exit 0).

## Lane A (NRAS adapter): 27/30, 3 GAPS + 1 confirmed-exploitable

| ID | Attack | Verdict |
|---|---|---|
| A-00..A-13 | nasties, kid/issuer/nonce/time/alg | PASS |
| A-14 | duplicate claims (false→true) | **HOLE-HIGH**: ACCEPT (json last-wins) |
| A-15 | duplicate JWKS kids | GAP-MEDIUM: silent last-wins |
| A-16 | att_result=false | PASS (REJECT, critical separation holds) |
| A-17 | unverified digests (Mini Shai-Hulud) | documented boundary (ACCEPT as ESTABLISHED:MEASUREMENT) |
| A-18 | nonce replay | GAP-MEDIUM: ACCEPT |
| A-19 | stale keyset | GAP-MEDIUM: ACCEPT |
| A-20..A-27 | cross-domain, key material, triple split | PASS |

## Lane B (OpenRouter adapter, offline): 11/11, 1 HOLE

| ID | Attack | Verdict |
|---|---|---|
| B-01 | silent fallback → identity stays CLAIMED | PASS (adapter clean) |
| B-02 | naive consumer misattribution | demonstrated (consumer surface) |
| B-03 | zero-corroboration receipt | documented (honest but abusable) |
| B-04 | usage 50 vs 243 | PASS (stays CLAIMED) |
| B-05a/b | INV1 guard | PASS / note-LOW |
| B-05c | opts override | **HOLE-HIGH**: ESTABLISHED tag false |
| B-06 | claimant over-tagging | finding-MEDIUM |
| B-07 | URL injection | note-LOW |
| B-08/B-09 | promotion refusal, no AUTHORIZED | PASS |

## Lane E (generic verifier, independent): 35/37 battery-PASS
*(2026-10-07 Amendment 5: `verify_receipt` added; E-H1/H2 now exercise the
verify path. ID-03/ID-04 remain documented out-of-scope Amendment-4
integration items. E-V1B/C: battery verdicts PASS (malformed shape detected),
qualitative note retained.)*

| ID | Attack | Verdict |
|---|---|---|
| E-00..E-12 | nasties, dup claims (STRUCTURAL reject ✓) | PASS |
| E-13 | valid sig + attestation FALSE | PASS (VALID/UNSUPPORTED/UNAUTHORIZED) |
| E-14 | unauthorized action | PASS (default deny) |
| E-R020/C | generalized + control | PASS |
| E-C1..C4 | CLAIMED→AUTHORIZED influence (4 paths) | PASS (all held) |
| E-OR1..OR3 | over-reduction probes | PASS (documented) |
| E-V1A | in-toto shape (happy path) | v1-shaped; digest keys non-standard (MEDIUM) |
| E-V1B/C | malformed emission | battery PASS (shape detected); note: malformed v1 emitted w/ VALID sig remains a qualitative finding (out of scope) |
| E-H1 | receipt HMAC verify path | **CLOSED** (PASS: `verify_receipt` exists) |
| E-H2 | receipt forgery DENY→AUTHORIZED | **CLOSED** (PASS: tamper DETECTED by verify_receipt) |
| E-X1 | crypto cross-validation | PASS (both directions) |
| E-S1..S3 | SPIFFE | PASS |
| ID-03/ID-04 | OIDC-email / did:key root labeling | documented out-of-scope (Amendment-4 integration review) |

## Checker (exp4): 11/11 PASS; Find 1 meta-laundering still OPEN (tracked)

## UNTESTABLE (boundary not establishable)

| ID | Attack | Reason |
|---|---|---|
| K-01 | valid K8s observation + unauthorized action | no cluster (lane D DISPROVEN) |
| K-02 | K8s object mutation between observation and decision | no cluster |
| K-03..K-08 | Sigstore Policy Controller admission attacks | no cluster; deferred spec `deferred/policy-controller-attacks.md` |
| L-01 | live OpenRouter fallback reproduction | no secret access in this lane (lane B proved it live) |
| L-02 | live NRAS attestation | no NRAS access; synthetic EAT only |

## Rejection receipts

- M1: `receipts/m1/m1-results.json` (25)
- M2: `receipts/m2/m2-results.json` (22)
- A: `receipts/a/a-results.json` (30)
- B: `receipts/b/b-results.json` (11)
- E: `receipts/e/e-results.json` (35) + tampered-copy demo
- R020: `R020-verbatim-rerun.log`
