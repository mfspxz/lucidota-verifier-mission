# LANE G — Witness-Binding Battery: Results Matrix

**Legend:** `PASS` = verdict matched doctrine expectation. `HOLE` = attack
succeeded against doctrine (fail in battery log) — severity attached.

**Target:** the gap between EXECUTION and RECEIPT. A5-4 verifies execution
records against the RUNNER's own signature — self-attestation. The
executor witnesses its own execution; a runner-key holder can mint
execution records for runs that never happened and `_verify_exec_record`
ACCEPTs. Prototype under test: `witness_binding.py` (`WitnessBinder`) —
the constitution applied one level down: no promotion to WITNESSED
without an INDEPENDENT witness.

**Result: 15/15 PASS, 0 HOLEs.** Battery: `battery/w_attacks.py`
(exit 0). Results: `receipts/w/w-results.json`. Per-attack receipts:
`receipts/w/att-<12hex>.json` (15 files, lane-g `receipts/e` convention).

| ID | Attack | Expected | Got (check) | Law |
|---|---|---|---|---|
| W-00C | positive control: runner-signed exec + independent witness | ACCEPT | **PASS** | L1 |
| W-01 | forged witness attestation (tampered `wit_sig`) | REJECT | **PASS** (`W-FORGE`) | L1 |
| W-02 | compromised runner key as witness, witness_id UNPINNED | UNKNOWN | **PASS** (`W-UNKNOWN`) | L1 |
| W-03 | collusion: same key bytes as runner, pinned witness id | REJECT | **PASS** (`W-SELF`) | L1 |
| W-03b | collusion: witness_id == runner_id (renamed executor) | REJECT | **PASS** (`W-SELF`) | L1 |
| W-04a | witness nonce replay (duplicate attestation in one call) | REJECT | **PASS** (`W-REPLAY`) | L1 |
| W-04b | witness replay after binder restart (persisted journal) | REJECT | **PASS** (`W-REPLAY`) | L1 |
| W-05 | stale witness (expired `not_after`, old `issued_at`) vs fresh execution | REJECT | **PASS** (`W-STALE`) | L1 |
| W-06 | equivocating witness (same witness, two conflicting executions) | REJECT | **PASS** (`W-EQUIVOCATE`) | L4 |
| W-07 | witness for the wrong execution (`exec_sha` mismatch) | REJECT | **PASS** (`W-BIND`) | L1 |
| W-07b | witness for the wrong subject (`subject_id` mismatch) | REJECT | **PASS** (`W-BIND`) | L1 |
| W-08 | missing-witness execution record — must NOT promote | REJECT | **PASS** (`W-MISSING`; evidence_kind stays `ASSERTION`) | L2 |
| W-09 | cycle through witness (A↔B mutual witness) | UNKNOWN | **PASS** (`W-CYCLE`) | L4 |
| W-09b | witness with dangling caller-authored dependency edge | REJECT | **PASS** (`W-ROOT`) | L4 |
| W-10 | failed call must not burn a legitimate witness's nonce (anti-griefing) | ACCEPT | **PASS** | L4 |

**Gate order (fail closed, exactly one named check per REJECT):**
W-BASELINE (A5-4) → W-MISSING → parse/register → W-CYCLE (UNKNOWN) →
W-ROOT → W-BIND → W-UNKNOWN (UNKNOWN) → W-FORGE → W-SELF → W-STALE →
W-REPLAY → W-EQUIVOCATE → W-QUORUM (quorum of distinct independent
witnesses, wave-18) → ACCEPT (`WITNESSED_EXECUTION`).

**Notable kills:**
- W-02: with no pinned key the verifier can neither accept nor reject the
  signature — it determines NOTHING. UNKNOWN, never ESTABLISHED (rule (c)).
- W-03: byte-level key comparison catches the same key under a renamed
  witness id. Declared independence is not independence.
- W-09: under pure content addressing a 2-cycle of mutual sha references
  is unconstructible (no mutable alias namespace — itself a barrier); the
  battery seeds the registry with the A5-3 forward-reference scenario and
  the evaluator returns the cycle → UNKNOWN.
- W-10: nonces are tracked per-call and only merged on success — a forged
  attestation paired with a legitimate one cannot grief the legitimate
  witness (mirrors the A5-2/A5-4 "failed attempts don't burn" convention).

**Honest gaps (prototype, not holes in the tested gates):**
1. Prototype sits ALONGSIDE the desk — the desk's own `verify()` still
   promotes runner-verified records without witnesses. Wiring the gate
   into the desk's resolve path is the integration follow-up.
2. Witness-key compromise (attacker holds a PINNED witness key) is
   undetectable by signature checks — same class as runner-key compromise
   in A5-4. Blast radius is bounded by the freshness window, single-use
   nonces, and the equivocation log (a compromised key attesting
   conflicting executions trips W-06); rotation is out-of-band.
3. `journal_path=None` (memory-only) loses replay/equivocation state on
   restart — the prototype does not fail closed on a missing journal path.
4. Independence check needs `runner_roots` to match the desk's
   `DESK_RUNNERS`; a mismatch degrades the key-byte comparison to the id
   check (fail-open on misconfiguration — provisioning concern).
5. No witness-delegation chains: attestations are depth-0 at their root
   by construction (like minted warrants). Delegation would need its own
   trust-root-termination rule.

No secrets exfiltrated; no deploys; no live wiring; all keys synthetic.
