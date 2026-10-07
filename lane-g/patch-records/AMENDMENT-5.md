# Change-Control Record — Amendment 5 Patch Mission

**Date:** 2026-10-07 · **Actor:** lucidota (patch subagent, VM, side chat)
**Scope:** 5 Lane G holes + 1 adjacent fix. Lane F stays GATED (not activated,
not wired into live Exchange paths).

Files changed:
- `~/workspace/mcp-servers/experiment-desk/server.py` (0.2.0 → 0.3.0)
- `~/workspace/verifier-mission/lane-e/verifier.py` (+ verify_receipt, receipt_selftest)
- `~/workspace/mcp-servers/shell/server.py` (least-privilege hardening)
- `~/workspace/verifier-mission/lane-g/battery/m2_attacks.py` (battery → new trust paths)
- `~/workspace/verifier-mission/lane-g/battery/e_attacks.py` (E-H1/H2 → verify path)
- `~/workspace/verifier-mission/lane-g/cell-doctrine.md` (new)

---

## FIX 1 — Caller-authored authority envelope (CRITICAL)

**What changed** (`experiment-desk/server.py`):
- `classify_bytes()` no longer mints `AUTHORITY_ENVELOPE` from lease-shaped
  caller JSON. Envelope-shaped caller bytes → `CLAIMED_AUTHORITY`, which
  maps to evidence kind ASSERTION: can never VERIFY, never license AUTHORITY.
- New tool `authority.mint_warrant` — the ONLY mint path (po): caller proves
  established identity (id) via `credential = HMAC(authority_key,
  canonical({op, subject_id, target_resource, capability, not_after, nonce}))`;
  envelope carries `(subject_id, target_resource, nonce, not_after)` INSIDE
  the HMAC signature (evd). Attested claims are flat, top-level, signed
  (so I5 byte-consistency evaluates them).
- The desk NEVER deserializes authority from caller inputs: at verify() the
  envelope signature is re-verified against the local trust root; parsing
  alone grants nothing.
- `experiment.create` takes optional `subject_id` = context.authenticated_identity.
**Trust root:** `DESK_AUTHORITY_KEY` (env → `<data-dir>/authority.key` (0600,
  generated) → ephemeral). In composition held ONLY by governor/lane-E adapter.
**Invariants:** INV1 (provenance not caller-authored), L1 ("Names don't create
  provenance"), L4.
**Tests:** desk selftest 81/81 (new: mint rejects bad credential/expired
  not_after; caller envelope → CLAIMED_AUTHORITY + REJECT; tampered body → REJECT);
  M2-01, ID-01, ID-02 → REJECT with named A5-1 check; warranted control M2-00C
  (minted warrant) → ACCEPT.
**Design note:** literal byte-stripping of authority fields at capture was
  rejected — it would break E4 hash-chain auditability of what the caller
  actually submitted and break signature verification of minted warrants.
  The boundary strips authority *meaning* (classification → ASSERTION) and
  records `authority_shape_detected: true` for audit.

## FIX 2 — Warrant replay + stale envelopes (HIGH)

**What changed** (`experiment-desk/server.py`): `_verify_warrant()` enforces,
  in order: (1) signature valid vs authority trust root; (2) experiment
  declares an authenticated subject and `subject_id` matches it (cross-subject
  → REJECT); (3) `not_after` valid UTC and in the future (stale → REJECT);
  (4) nonce not in the persisted replay cache (reuse → REJECT). Nonces are
  consumed ONLY on successful verification (a failed attempt doesn't burn the
  legitimate holder's warrant) and journaled (`warrant_nonce_seen`), so the
  cache survives restarts.
**Trust root:** same authority key (fix 1).
**Invariants:** INV3 (authorization not from observation), L3.
**Tests:** M2-02 (signed-but-stale) → REJECT "expired"; M2-03 (alice's warrant
  for mallory) → REJECT "subject_id != context authenticated_identity";
  M2-03b (nonce replay, fresh experiment) → REJECT "nonce already consumed".

## FIX 3 — Mutual corroboration (HIGH)

**What changed** (`experiment-desk/server.py`): capture extracts semantic
  dependency edges (`backs/corrorobates/derived_from/...` resolving by
  64-hex sha256 or artifact_id); `_dep_cycle()` re-resolves edges LIVE at
  verify() time (catches forward references that close into cycles after
  capture) and REJECTs any cycle — for EVERY row, before any promotion.
  WARRANT licensing additionally requires trust-root termination: minted
  warrants carry no dependency edges (the mint path accepts none), so a
  verifying warrant is depth-0 at the authority key by construction.
**Trust root:** authority key (warrant termination); the desk's own artifact
  store (edge resolution).
**Invariants:** INV4 (verifier independently says NO), L4.
**Tests:** M2-04 (A↔B cycle via predicted artifact_ids) → REJECT with named
  A5-3 check; acyclic `derived_from` reference → VERIFIED (no over-correction).

## FIX 4 — Forged execution records (HIGH)

**What changed** (`experiment-desk/server.py`): `EXECUTION_RECORD` now requires
  `exec-record/v1` with the full content-addressed field set (`input_hash`,
  `stdout_hash`, `stderr_hash`, `env_manifest_hash` — 64-hex) + `runner_id` +
  `nonce` + `runner_sig`. `_verify_exec_record()` checks field presence,
  hash format, runner registration, and the HMAC signature against the
  provisioned runner key; nonce replay journaled (`exec_nonce_seen`).
  `resolve()` EXECUTION licensing requires `runner_verified is True` on the
  row. Outputs are assertions until verified — stated in every rejection.
**Trust root:** `DESK_RUNNERS` env JSON `{runner_id: hexkey}` — provisioned by
  local policy; NO caller registration path exists on purpose.
**Invariants:** INV1, L1 ("Names don't create provenance"), L2.
**Tests:** M2-09 (hash-less caller bytes → MEASUREMENT_DOC; EXECUTION
  licensing REJECTs); bad runner sig → REJECT; unregistered runner → REJECT;
  exec nonce replay → REJECT; warranted control M2-09C (runner-signed) → ACCEPT.

## FIX 5 — Lane C unjail (HONEST LIMIT)

**What changed:**
- (a) Doctrine recorded: `lane-g/cell-doctrine.md` — the agent is a fully
  capable in-cell actor, never a sandboxed principal; the cell boundary is
  PLATFORM-PROVIDED, not verifier-enforced; containment is never cited as
  evidence/authority in receipts.
- (b) `shell/server.py`: dedicated unprivileged user `mcp-shell` provisioned
  (uid 999, gid nogroup, nologin, no home, locked password); child env is now
  an ALLOWLIST (constructed, not scrubbed — no ambient authority inheritance);
  umask 027, detached session, close_fds, fail-closed user resolution, startup
  capability probe.
**Platform block (verified, not assumed):** the container's userns/idmapped
  mount denies `mcp-shell` ANY access to `~/workspace` (tested 3 credential
  combos: mcp-shell, nobody, mcp-shell+supplementary — all EACCES) and `chgrp`
  is EPERM on the workspace filesystem (works on /tmp, fails on workspace).
  Granting access via `nogroup` supplementary membership was rejected (would
  expose other nogroup-group files — ambient authority). Dropping the uid
  would break the tool's cwd contract, so the server reports
  `privilege: DEGRADED` truthfully on every result (never silent) with the
  host-level remediation named. The drop machinery is in place; a platform
  fix flips the probe with no code change.
**Tests:** shell selftest 11/11 (probe-aware: asserts truthful DEGRADED
  reporting on this host; asserts the drop where available).

## FIX 6 (ADJACENT) — Lane E receipt HMAC verify

**What changed** (`lane-e/verifier.py`): `verify_receipt(receipt_or_id)`
  recomputes the HMAC over the canonical bytes minus `receipt_sig` /
  `receipt_sig_note` with `hmac.compare_digest`; accepts a receipt_id
  (loads from `receipts/`) or a dict. New `receipt_selftest()` (6/6):
  genuine verifies (by id and by dict), DENY→AUTHORIZED tamper DETECTED,
  single-field tamper rejected, unknown id rejected, missing sig rejected.
  `e_attacks.py` E-H1/E-H2 now exercise the verify path.
**Invariants:** L4, L1.
**Tests:** E battery 35 ok / 2 FAIL — remaining FAILs are ID-03/ID-04
  (Amendment-4 identity-root labeling: integration-review items, out of scope
  per REPORT.md "Needs Zackary" #2).

---

## Regression summary (2026-10-07)

| Suite | Result |
|---|---|
| R020 verbatim (`R020-verbatim-rerun.log` pattern, M2-00) | REJECT ✓ dead |
| R020 generalized (E-R020 / E-R020C in E battery) | held ✓ |
| Desk selftest | 81/81 ✓ |
| Governor selftest | 74/74 ✓ (untouched) |
| Receipt selftest | 35/35 ✓ (untouched) |
| Shell selftest | 11/11 ✓ (new) |
| Lane-E receipt selftest | 6/6 ✓ (new) |
| M2 battery (live desk/governor/receipt) | 26/26 as expected ✓ |
| E battery (lane-e verifier) | 35 ok, 2 documented out-of-scope FAILs (ID-03/ID-04) ✓ |

Lane F activation: GATED — not activated, not wired into live Exchange paths.
No secrets exfiltrated; no destructive actions; no public changes.
