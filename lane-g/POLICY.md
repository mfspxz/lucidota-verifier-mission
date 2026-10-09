# WITNESS QUORUM POLICY

**Status:** decided. **Decided by:** operator (wave-18 witness-key-bounds
next_gap: "set min_witnesses=2 for deployments where witness keys are not
hardware-held"). **Enforced:** experiment-desk `DESK_WITNESS_QUORUM`
(default 2); `WitnessBinder.min_witnesses` parameter (lane-g,
`witness_binding.py`, commit 813ff3d).

## 1. The default-1 vs deployment-2 rule

- **Library default is 1.** `WitnessBinder.__init__` defaults
  `min_witnesses=1`, preserving legacy behavior. Tightening is policy's
  call, not the module's — a library must not silently change the
  acceptance semantics of its callers.
- **Deployment rule is 2.** Every deployment call site where witness keys
  are NOT hardware-held must construct the binder with
  `min_witnesses=2` (or set `DESK_WITNESS_QUORUM=2`, the desk default).
  A single compromised witness key is signature-undetectable
  (KB-01/KB-02/KB-06 CONFIRMED residuals); quorum is the only in-module
  tightening that raises the bar (KB-07 → `W-QUORUM` REJECT).
- **Explicit 1 requires justification.** Setting `min_witnesses=1` at a
  deployment is allowed ONLY when every witness root meets the
  hardware-held criteria in §2. The decision and the custody evidence
  must be recorded here (there are currently no such deployments).

## 2. Hardware-held key criteria

A witness root counts as hardware-held ONLY if ALL of the following hold:

1. The private key was generated inside the hardware security boundary
   (HSM, TPM, secure element, smartcard) and never existed in software.
2. Signing happens inside the boundary — the private key is not exportable
   even by the legitimate holder.
3. Attestation signing is bound to the observed execution bytes; the
   witness cannot be made to sign arbitrary payloads (no oracle).
4. Loss/theft of the hardware is detectable and the root is revocable
   out-of-band.

Env vars, files, hex literals, KMS-envelope keys decrypted in process
memory, and CI/CD secrets are NOT hardware-held — they are
software-held, and the deployment-2 rule applies.

**Current inventory: no deployment meets these criteria.** Every witness
root in use today is software-provisioned, so `min_witnesses=2` binds
everywhere.

## 3. Quorum-failure semantics

Measured (KB-07, `kb-results.json`): when fewer than `min_witnesses`
distinct independent witnesses attest, `verify()` returns
`REJECT` with `failed_check="W-QUORUM"`.

- **REJECT, not downgrade.** A quorum failure never degrades to
  single-witness ACCEPT — fail closed.
- **Burns no nonces.** The failed attempt consumes no witness nonces and
  writes no equivocation-log entries, so a failed quorum attempt cannot
  grief legitimate witnesses (W-10 parity). Extended to the policy config
  by P1 (`battery/policy_quorum_test.py`): the same binder ACCEPTs once
  the second distinct witness attests.
- **Distinctness is by witness_id.** Two attestations from the same
  witness do not satisfy quorum (P2). Witness IDs are policy-provisioned,
  never caller-declared; W-SELF already compared key bytes against the
  runner's.
- **Malformed quorum config fails closed.** `DESK_WITNESS_QUORUM` that is
  not a positive integer → `W-CONFIG` REJECT (P4). Silence is never the
  fallback.

## 4. Blast-radius summary (from witness-key-compromise.md)

One execution record promoted to WITNESSED per compromised key (per
quorum slot). The promotion is *recorded* — the equivocation log, nonce
journal, and receipts make the lie attributable after the fact (which
key, which triple, which exec_sha) — but nothing in this module
*prevents* the first lie. k compromised keys still defeat a k-quorum;
out-of-band key rotation and revocation is the real remediation.

**Key rotation/revocation is deferred per the campaign secret freeze.**
No independent rotation is performed in this lane, and no rotation
machinery is built here. This policy records the deferral; it does not
solve it. Wave-18 next_gap ("out-of-band witness-key rotation/revocation
remains the real remediation") stays open and assigned to the operator.

## 5. Call-site survey (this lane)

| Call site | Custody class | Action |
|---|---|---|
| `mcp-servers/experiment-desk/server.py:985` (`Desk._witness_gate`, W-CONFIG site at 1039–1040) — deployment resolve path; roots from `DESK_WITNESSES` env | software-held (env-provisioned) | `min_witnesses` from `DESK_WITNESS_QUORUM`, default 2 (this lane) |
| `verifier-mission/integration-test-1.py:111` — test composition harness; synthetic hex keys | software-held (test fixtures) | `min_witnesses=2`, two witnesses minted (this lane) |
| `lane-g/battery/w_attacks.py`, `kb_attacks.py` — attack batteries; synthetic keys | test fixtures (not deployments) | default 1 kept; KB-07/KB-08 already parameterize quorum — no change |
| `cloud-service/redteam-r2/witness/exploit_witness.py` — attacker tooling | n/a (adversary side) | no change |

No HONEST GAP: no deployment site was found that cannot name two
independent witnesses, so no single-witness residual needed documenting.

## Enforcement tests

`lane-g/battery/policy_quorum_test.py` — P1 (single REJECTs, quorum
ACCEPTs, no nonce burned), P2 (same-witness twice REJECTs), P3 (env
parsing: default 2, explicit 1, garbage/non-positive fail closed),
P4 (desk `_witness_gate` W-CONFIG on malformed env). All green at
commit time. `integration-test-1.py` step 2 exercises the policy config
end-to-end (19/19 checks, verdict ACCEPT under quorum=2).
