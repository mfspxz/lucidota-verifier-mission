# LANE F — Change-Control Log

Per integration change: what code changed · capability added · trust root
introduced · permissions required · environment touched · anything mutated ·
evidence generated · what remains unverified · invariants exercised ·
regression tests. **Append-only.** Nothing here may be activated without
lanes E+G green and separate authorization.

---

## CC-001 — Lane scaffold + adapter core (2026-10-06, ~17:50 PDT)

- **Code changed:** NEW `integration/adapters.py` (v0.1.0-staged),
  NEW `integration/trust_domains.py`, NEW `integration/__init__.py`.
  No existing file modified.
- **Capability added:** 7-question evidence intake producing receipt
  envelopes; adapter registry per trust domain; rejection→receipt minting;
  `resolve_kind()` + `assert_no_declared_kind_promotion()` mechanical
  claim-kind enforcement; staged `bind_verification()` contract for lanes
  E/G; inactivity gate (`LANEF_INTEGRATION_ACTIVE`, default off).
- **Trust root introduced:** NONE. Four domains DECLARED
  (nvidia-nras, exchange-worker-signal, governor-delegation,
  experiment-desk); all marked `operational: False`. Declarations are not
  roots.
- **Permissions required:** none (no credentials read, no secrets printed,
  no key material generated).
- **Environment touched:** none (no env vars set by the code; reads one
  opt-in flag).
- **Anything mutated:** NOTHING. No live file (Exchange worker, governor,
  desk, receipt server) modified; no receipts stored anywhere persistent;
  tests use the receipt server class in-memory via read-only import.
- **Evidence generated:** 26/26 self-test pass
  (`python3 integration/adapters.py`), including wiring-audit T10 proving
  worker.js + governor/desk/receipt servers contain zero references to this
  lane; rejection and intake envelopes verify against the real receipt
  server (18/18 checks).
- **Remains unverified:** verifier behavior (staged); signature/nonce paths
  for all domains; whether sibling lanes accept the `bind_verification`
  contract; the stipulated 7-question set vs any canonical set.
- **Invariants exercised:** INV1 (adapter-stamped fields), INV2
  (assertion-shaped rejection), INV4 (staged verifier fails closed;
  verifier≠observer rule coded), R11/`kinds_self_attested` honored.
  INV3 exercised only as map documentation (governor untouched).
- **Regression tests:** self-test suite in `adapters.py` (26 tests).
  R020 shape: RELATIONSHIP→AUTHORIZATION edge absent by construction
  (no authorization code exists in this lane).

---

## CC-002 — Trust-domain declarations (2026-10-06, ~17:50 PDT)

- **Code changed:** NEW `integration/trust_domains.py`.
- **Capability added:** data declarations for 4 domains with per-domain
  "unverified" lists (the honest gap inventory per domain).
- **Trust root introduced:** NONE (all `operational: False`).
- **Permissions required / environment touched / mutated:** none / none /
  NOTHING.
- **Evidence generated:** declarations import cleanly; `declared_domain_ids()`
  returns 4 ids.
- **Remains unverified:** every item in each domain's `unverified` list.
- **Invariants exercised:** none directly (data file).
- **Regression tests:** covered by CC-001 suite (registry acceptance uses
  `AdapterSpec` shape).

---

## CC-003 — Architecture map + docs (2026-10-06, ~17:55 PDT)

- **Code changed:** NEW `ARCHITECTURE-MAP.md`, NEW `README.md`, this file.
  Pipeline table in `ARCHITECTURE-MAP.md` mirrors the `PIPELINE` data table
  in `adapters.py` (single source of truth is the code).
- **Capability added:** none (documentation).
- **Trust root introduced / permissions / environment / mutated:**
  none / none / none / NOTHING.
- **Evidence generated:** none beyond the code tests.
- **Remains unverified:** n/a (docs).
- **Invariants exercised:** n/a (docs).
- **Regression tests:** n/a.

---

## Activation checklist (all must be true before ANY activation request)

See `ACTIVATION-CHECKLIST.md` — the full ordered list with verification
procedures and current statuses. Summary:

- [ ] Lane E verifier green: satisfies `bind_verification` contract,
      INV4 demonstrated (independent NO on adversarial inputs)
- [ ] Lane G red-team green: battery passes against this layer's intake
      and rejection paths
- [ ] Zackary authorizes activation explicitly (separate from this build)
- [ ] Per-domain trust roots operationalized (keys held by verifier, nonce
      freshness, signature paths tested) — one CC entry per domain
- [ ] Wiring PR reviewed: live-path call sites added behind the same flag,
      with the flag OFF by default in production

---

## CC-004 — RIM declaration + Amendment-4 design-review rule (2026-10-07, ~23:45 PDT)

- **Code changed:** `integration/trust_domains.py`: NEW `rim` domain
  entry (status DECLARED, operational False) consistent with lane-a
  RIM-VERDICT (direct-REST BOUNDARY_UNVERIFIED, deliberate
  non-implementation); NEW `IDENTITY_ALLOWED_ROOTS` /
  `IDENTITY_FORBIDDEN_ROOTS` doctrine data and
  `review_identity_doctrine(domain_entry)` — design-review check raising
  `AdapterRejection` (receipt minted) on forbidden institutional identity
  roots (Amendment 4 + L1/L2). `integration/adapters.py`: NEW optional
  `identity_root` kwarg on `AdapterSpec` (backward compatible);
  self-test extended T27–T30 (Amendment-4 accept-all-declared, reject
  KYC-root prose, reject bank-kyc label, RIM declared-but-unverified).
  `README.md` domain table unchanged (registry key addition only).
- **Capability added:** design-review identity-root screening; RIM named
  as declared-but-unverified trusted-reference target.
- **Trust root introduced:** NONE (RIM DECLARED; `operational: False`).
- **Permissions required / environment touched / mutated:** none / none /
  NOTHING (lane-f's own files are staged, not live).
- **Evidence generated:** self-test 30/30
  (`python3 integration/adapters.py`), receipts
  `receipts/selftest-rerun-2026-10-07.json` (26/26 baseline) and
  `receipts/selftest-after-review-2026-10-07.json` (30/30).
- **Remains unverified:** RIM lookup paths + decode/chain validation +
  anchor pinning (lane-a follow-up); the negation-context handling in
  the review rule is crude — it is a review aid, not a proof.
- **Invariants exercised:** INV1/INV2 unchanged; Amendment-4 doctrine
  (no KYC/institutional identity roots) enforced at design-review level.
- **Regression tests:** T27–T30 added; prior 26 all still green; wiring
  audit (T10) still clean — no live file references this lane.
