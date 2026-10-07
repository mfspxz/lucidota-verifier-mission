# LANE F — DRAFT Change-Control Entries (NOT APPLIED)

**DRAFT ONLY. None of these entries has been applied.** They describe what
activation WOULD change, in the mandatory integration-change accounting
format (code changed · capability added · trust root · required
permissions · environment touched · mutation status · evidence generated ·
unresolved unknowns · exercised invariants · regression tests). They may
only move into `CHANGE-CONTROL.md` after ACTIVATION-CHECKLIST.md AC-01
through AC-10 all hold AND AC-10 (explicit go-ahead) is recorded.

---

## CC-DRAFT-A1 — Activation enablement (flag ON in the intended environment)

- **Code changed:** none (flag is read-only; no code change to enable).
  `LANEF_INTEGRATION_ACTIVE=1` set in the designated environment only.
- **Capability added:** the lane's entry points become callable in that
  environment: adapter intake, registry, claim-kind enforcement,
  rejection→receipt minting. `bind_verification` remains staged
  (VERIFIER_STAGED=True) until CC-DRAFT-A2.
- **Trust root introduced:** NONE. All domains remain DECLARED/STAGED;
  no signatures checked, no kinds established.
- **Permissions required:** none (no credentials read).
- **Environment touched:** the designated environment only (flag set
  there). Production stays flag-OFF (verify AC-09).
- **Anything mutated:** flag state in one environment. No live file
  modified by the flag itself.
- **Evidence generated:** activation receipt; acceptance run
  (self-test + wiring audit + flag-ON smoke).
- **Remains unverified:** everything AC-08/AC-02/AC-03 require.
- **Invariants exercised:** INV1, INV2, declared-kind enforcement —
  all mechanical, no trust needed.
- **Regression tests:** self-test suite + wiring audit + flag-ON smoke.

---

## CC-DRAFT-A2 — Verifier binding live (VERIFIER_STAGED → False)

- **Code changed:** `integration/adapters.py`: `VERIFIER_STAGED = False`;
  `bind_verification()` post-activation contract becomes reachable.
- **Capability added:** lane-E/G verifier output can bind to observation
  receipts, producing VERIFIED_EVIDENCE; `kind_established` can become
  non-null.
- **Trust root introduced:** the lane-E/G verifier identity +
  per-domain trusted references (operationalized per AC-08).
- **Permissions required:** none for the binding code itself; the
  verifier's keys are held by the verifier (INV4), never by this lane.
- **Environment touched:** same environment as A1.
- **Anything mutated:** verifier-judgment binding writes chained
  receipts via `receipt.store` (append-only).
- **Evidence generated:** first bound VERIFIED_EVIDENCE receipt(s);
  verifier-NO demonstration retained.
- **Remains unverified:** verifier output schema drift vs contract;
  replay of verifier judgments.
- **Invariants exercised:** INV4 (verifier≠observer check, independent
  grounds), INV2 (receipt chaining, not re-wrapping).
- **Regression tests:** self-test + staged-binding regression (T7's
  complement: warranted bind ACCEPTS, verifier==observer REJECTS).

---

## CC-DRAFT-A3 — nvidia-nras trust-root operationalization

- **Code changed:** `integration/trust_domains.py`: nvidia-nras entry →
  status OPERATIONAL; `operational: True`; adapter registered with
  signature-verification capture path (EAT signature vs NVIDIA RIM/CA
  chain), nonce-freshness binding.
- **Capability added:** NRAS EAT evidence can reach VERIFIED_EVIDENCE
  (subject to lane-E/G).
- **Trust root introduced:** NVIDIA attestation CA chain as trusted
  reference; RIM bundles per CC-DRAFT-A4 or NRAS-absorbed (Zackary's
  call per lane-a RIM-VERDICT).
- **Permissions required:** none (public CA chain; verifier fetches).
- **Environment touched:** none (declaration + code only).
- **Anything mutated:** receipts mint VERIFIED_EVIDENCE for NRAS
  evidence that passes signature + nonce checks.
- **Evidence generated:** first NRAS VERIFIED_EVIDENCE receipt with
  verifier identity + trusted reference + fresh nonce.
- **Remains unverified:** JWKS authenticity independent of lane-a's
  fetch; OCSP/RIM egress-failure handling.
- **Invariants exercised:** INV1 (adapter-stamped intake), INV4
  (NRAS-as-verifier held to independent grounds).
- **Regression tests:** self-test + NRAS signature/nonce test vectors.

---

## CC-DRAFT-A4 — rim trust-root operationalization

- **Code changed:** `integration/trust_domains.py`: rim entry →
  status STAGED (first) then OPERATIONAL; lane-a follow-up decides:
  NVAT-SDK-path RIM lane OR explicit NRAS-absorbed decision (AC-08).
- **Capability added:** RIM-bundle trusted reference for NRAS evidence.
- **Trust root introduced:** pinned RIM-bundle anchors (if SDK lane);
  or recorded NRAS-absorption decision (if out of scope).
- **Permissions required:** none.
- **Environment touched:** none.
- **Anything mutated:** none until verification path exists.
- **Evidence generated:** RIM bundle receipt(s) or absorption-decision
  record.
- **Remains unverified:** direct-REST paths; CoRIM/CBOR/COSE decode;
  anchor pinning.
- **Invariants exercised:** INV4 (trusted reference held by verifier).
- **Regression tests:** self-test + RIM verdict consistency check.

---

## CC-DRAFT-A5 — experiment-desk trust-root operationalization

- **Code changed:** `integration/trust_domains.py`: experiment-desk →
  OPERATIONAL after desk `verify` semantics + artifact identity
  (ADAPT-002) are resolved by the verifier redesign.
- **Capability added:** desk observations can reach VERIFIED_EVIDENCE
  via desk verify + independent re-run.
- **Trust root introduced:** desk pre-registration commitments +
  artifact identity as trusted references.
- **Permissions required:** DESK_AUTHORITY_KEY custody (AC-05) —
  the desk's mint path is the only AUTHORITY source this lane trusts.
- **Environment touched:** none.
- **Anything mutated:** VERIFIED_EVIDENCE receipts for desk artifacts.
- **Evidence generated:** first desk-artifact VERIFIED_EVIDENCE receipt.
- **Remains unverified:** observation→SUPPORTED promotion semantics;
  artifact-identity binding strength.
- **Invariants exercised:** INV1, INV2, INV4 (independent re-run).
- **Regression tests:** self-test + desk-verify test vectors.

---

## CC-DRAFT-A6 — exchange-worker-signal / governor-delegation
  operationalization

- **Code changed:** `integration/trust_domains.py`: both entries →
  OPERATIONAL once governor corroboration mapping + lease↔evidence
  schema binding are tested (AC-08).
- **Capability added:** worker health signals carried as evidence with
  provenance; governor leases carried as authority artifacts (INV3:
  carried as authority, never promoted from observation).
- **Trust root introduced:** worker scoped credential (governor
  corroboration only — governor holds no worker secrets); governor
  identity via GOVERNOR_MCP_CREDENTIAL_SHA256.
- **Permissions required:** none (no secrets read by this lane).
- **Environment touched:** none.
- **Anything mutated:** evidence receipts for worker signals; authority
  provenance records for leases (no new authority minted by this lane).
- **Evidence generated:** first signal/lease provenance receipts.
- **Remains unverified:** signal schema; corroboration mapping;
  replay protection; expiry enforcement wiring (governor invariant 9).
- **Invariants exercised:** INV3 (authority never from observation),
  master invariant (RELATIONSHIP ≠ AUTHORIZATION).
- **Regression tests:** self-test + R020-regression (no RELATIONSHIP→
  AUTHORIZATION edge) + governor lease-verification vectors.

---

## CC-DRAFT-A7 — Wiring PR (live-path call sites, flag-gated)

- **Code changed:** Exchange worker, governor server, desk server,
  receipt server: call sites added behind `LANEF_INTEGRATION_ACTIVE`
  (flag OFF by default in production). NO live-file logic changed
  otherwise.
- **Capability added:** live paths can feed the integration layer when
  the flag is explicitly ON.
- **Trust root introduced:** NONE (this entry wires; roots come from
  CC-DRAFT-A3–A6).
- **Permissions required:** none.
- **Environment touched:** production deploy surfaces (review only —
  no deploy this entry).
- **Anything mutated:** live files get new call sites (append-only
  integration points; no existing behavior altered while flag OFF).
- **Evidence generated:** PR diff; wiring-audit re-run against the PR;
  flag-default-OFF verification.
- **Remains unverified:** n/a until written.
- **Invariants exercised:** all — flag-off behavior must be
  byte-identical to pre-PR behavior.
- **Regression tests:** self-test + wiring audit + full server
  regression suites (desk 81/81, governor 74/74, receipt 35/35, M2
  26/26, R020 verbatim+generalized).
