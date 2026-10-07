# LANE G — Over-Reduction Findings

**Amendment 3 attack class:** a pipeline that collapses a load-bearing
distinction into a false ACCEPT (or a false ESTABLISHED) is a bug. Each
finding names the erased distinction, the demonstration, and severity.

## CRITICAL

### OR-D1 — Desk: structural envelope classification erases issuer identity
`experiment-desk/server.py::classify_bytes` maps any JSON with
`{lease_id|receipt_id|...} + {content_hash|sha256|...}` keys to
`AUTHORITY_ENVELOPE` → `evidence_kind=WARRANT`. Anyone can mint these bytes
via `capture_artifact`. The distinction **"issued by an authority" vs "shaped
like an issuance"** is erased. Demonstrated: M2-01 (caller-authored envelope
→ AUTHORITY claim ACCEPT), M2-03 (cross-subject replay), M2-04 (mutual
corroboration). The desk enforces INV2/INV3/INV4 over its own records but
**INV1 fails at its intake boundary for external evidence**. Mitigation:
WARRANT classification must require cryptographic binding (signature under a
pinned authority key, or lease_id resolvable in the governor registry /
receipt_id in the receipt server) — i.e., the lane-E adapter must sit in
front of the desk before any external evidence is intake.

### OR-E3 — Lane E: receipt HMAC is mint-only; tamper-evidence unenforceable
`verifier.py` mints HMAC-SHA256 receipt seals but contains **no verification
function** (E-H1). Demonstrated: flipped `authz_verdict` DENY→AUTHORIZED in a
copied receipt; no code path distinguishes it (E-H2). The seal's own note
admits "NOT a trust root", but without a verifier the seal is decorative.
Additionally: silent rekey if `.receipt_key` is deleted (old receipts become
unverifiable, undetectably); same-uid read/write means the HMAC proves
nothing against host compromise.

## HIGH

### OR-A1 — Lane A: duplicate JSON claims collapse, attacker picks survivor
`verify.py` uses `json.loads` (last-wins, no duplicate detection). A token
with `x-nvidia-overall-att-result:false` then `:true` **ACCEPTs** (confirmed
empirically). The distinction **"one claim, one value"** is erased; the
survivor is attacker-chosen by position. Lane E already fixed this
(`_json_no_dup`); lane A needs the same.

### OR-E1 — Lane E: in-toto emission not self-validated
The adapter emits an in-toto Statement v1 alongside VALID_SIGNATURE without
validating the shape: `sub` absent (when not required) → `"name": null`;
dict-valued submods → empty `digest` map (E-V1B/C). The distinction
**"attestation valid" vs "emitted statement valid"** is erased — a consumer
feeding the statement to a strict in-toto validator gets garbage with a valid
signature next to it.

### OR-D3 — Desk: any WARRANT row licenses any AUTHORITY claim
`resolve()` requires ≥1 VERIFIED WARRANT row but never checks the warrant's
subject/capability binds to the claim (M2-03: alice's lease licenses
mallory's authorization). The distinction **"a warrant exists" vs "this claim
is warranted"** is erased.

### OR-D4 — Desk: structural EXECUTION_RECORD erases "executed"
Caller-authored `{cmd, exit_code, stdout}` bytes classify as
EXECUTION_RECORD → EXECUTION claims ACCEPT (M2-09). Lane C established
`runtime.tool_calls` is EMPTY (0 rows): no independent execution record
exists in-cell, so the fabrication surface is wide open.

### OR-B1 — Lane B: `opts` override erases "what we sent"
`payload.update(opts)` lets `opts["model"]`/`opts["messages"]` silently
replace the request, while receipt `materials.model_requested` (ESTABLISHED:
"the string we sent") still names the original (B-05c). The ESTABLISHED tag
is **false**. Fix: refuse or record overrides (allowlist opts keys).

### OR-D2 — Desk: caller-supplied run2 erases "independently verified"
`experiment.verify` takes `run2_metrics`/`run2_artifact_hash` from the
caller; the "second run" is caller-authored corroboration. The distinction
**"independent corroboration" vs "caller repeated the claim"** is erased at
the verify boundary (mitigated only by the journal's append-only honesty,
not by independence).

## MEDIUM

- **OR-A2** lane-a `fetch_keyset`: duplicate kids silent last-wins (A-15).
- **OR-A3** lane-a: 30-day-stale KeySet still trusted; `verify_eat` never
  checks `KeySet.fetched_at` age (A-19). Rotation only helps if the caller
  refreshes.
- **OR-A4** lane-a: nonce replay within freshness window ACCEPTs; no
  used-nonce cache (A-18). Caller must use a fresh challenge per verification.
- **OR-D5** desk: no expiry/supersession on warrant rows (M2-02; SCITT
  supersession pattern unhandled).
- **OR-E2** lane-e: digest keys `submods.gpu0` are not standard algorithm
  names — emission is v1-*shaped*, not v1-*interoperable* (E-V1A).
- **OR-B2** lane-b: claimant `openrouter.ai` tagged ESTABLISHED ("identified
  by OUR TLS/HTTP stack") with no cert pinning and no peer-cert capture;
  in this sandbox the TLS peer is the MITM egress proxy (B-06).
- **OR-C1** checker exp4: Find 1 meta-laundering two-step (ACCEPT→ACCEPT)
  remains OPEN (documented; needs derivation-path provenance).

## LOW

- **OR-E4** lane-e `es384.py`: high-S malleated signatures accepted (ECDSA
  property, not a forgery vector; breaks byte-identity assumptions).
- **OR-B3** lane-b: provider-controlled `generation_id` interpolated raw into
  the corroboration URL (B-07).
- **OR-A5** lane-a: `fetch_keyset` raises `KeyError` (not `KeyResolutionError`)
  on a key entry missing `kid` — unhandled shape, fail-untidy.

## Proven absent (attacked, held)

- Lane E triple split: 4 CLAIMED→AUTHORIZED influence attempts (E-C1..C4,
  E-R020/C) all held; `decide_policy` structurally sees only `established`.
- Lane E crypto: `es384.py` cross-validated both directions against
  OpenSSL/`cryptography` (E-X1); r/s range checks reject 0 and ≥N.
- Desk: taint permanence (M2-07), digest-locked prereg (M2-19), lifecycle
  anti-equivocation (M2-18), no-evidence resolve (M2-08), kind-licensing for
  renamed kinds (M2-05).
- Governor: all 6 gate attacks REJECT (worker health.write/accounting/
  health.transition/lease.mint, bare-string authority, forged lease_id).
- Lane B: INV1 top-level guard, promotion-demand refusal, no AUTHORIZED
  emission, usage-mismatch stays CLAIMED.
- Lane F (staged): composition-rule test — every pipeline node maps to
  organelle primitives (ev, evd+st, re, au+cp, po); no smuggled subsystem.
