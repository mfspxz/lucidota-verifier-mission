# verifier-mission — organelle mapping decisions

Independent-verifier mission repo (`~/workspace/verifier-mission`): 8 lanes
(a–h), each a verification subsystem. Prior wave-5 pass stamped all 8 with one
shared codon `vm` (host-registry collision) and mapped lane-f / lane-h to a
`dir` pseudo-mode that just returns "no single entrypoint" — a non-organelle.
Both fixed here: distinct codons for the 6 genuinely callable lanes; lane-f
and lane-h recorded as deliberate exclusions with reasons.

## Capability units found

| Unit | Source | Organelle op | Decision |
|---|---|---|---|
| verifier-mission-lane-a (`vm`) | `lane-a/attest.py` | `attest` | **Bespoke.** NVIDIA NRAS/EAT/JWKS/RIM trust-domain adapter: DISCOVER (fetch JWKS) → read-only PROBE → receipt → local VERIFY → adversarial test. Hardware-attestation domain; no ref organelle does attestation. |
| verifier-mission-lane-b (`vb`) | `lane-b/scripts/probe_phase1.py` | `probe` | **Bespoke.** Phase-1 read-only discovery probe; logs to ledger on completion, prints only redacted fields. A discovery probe, not `ref-scrape-extract` (no content extraction — surface discovery). |
| verifier-mission-lane-c (`vc`) | `lane-c/hardened_exec.py` | `exec` | **Bespoke.** Hardened subprocess executor (reference confinement implementation): resource limits, read-only mounts, no-net options stated honestly per-call. Process confinement is not among the 12 refs. |
| verifier-mission-lane-d (`vd`) | `lane-d/doctrine.py` | `check_doctrine` | **Bespoke.** Verifier-doctrine mapping for Kubernetes provenance. Pure, deterministic, synthetic fixtures only — never touches a live cluster. Proven valence (deterministic mapping). |
| verifier-mission-lane-e (`ve`) | `lane-e/verifier.py` | `verify` | **Bespoke.** Generic local signed-attestation verifier under the candidate "general information-verification machine" laws (L1: names don't create provenance…). Adversarial verification; not `ref-hash-seal` (verifies attestation semantics, not hash seals). |
| verifier-mission-lane-g (`vg`) | `lane-g/witness_binding.py` | `run` | **Bespoke.** Independent-witness binding prototype: closes the execution↔receipt gap (runner can't self-attest). Prototype → Candidate valence, stated honestly. |

## Reference-organelle check (all 12 considered, none adopted)

- `ref-hash-seal`: lane-e verifies *attestation semantics* (identity, witness
  binding), not hash seals.
- `ref-scrape-extract`: lane-b discovers a surface; it extracts nothing.
- `ref-ledger-append`: lane-b *logs* to a ledger, but the unit's contract is
  the probe, not the append.
- `ref-time-oracle`: lane-g binds witnesses to executions — not timestamping.
- Others: no overlap. Verdict: all six genuinely bespoke.

## Deliberate exclusions

- **lane-f** (`integration/adapters.py`, `integration/trust_domains.py`):
  README states STAGED — NOT ACTIVE, not wired into any live path. A library
  with no independently callable entrypoint → not a capability unit (becomes
  one when wired or given an entrypoint).
- **lane-h** (`phase2-boundary-audit.md`, `baseline-receipt.md`,
  `lane-d-completion-audit.md`): docs-only audit lane — no code to adapt.
- `integration-test-1.py`: integration test script (dev harness).
- `lane-*/receipts/`, `lane-*/evidence/`: run evidence (data).
- `lane-*/DOGFOOD-REPORT.md`, `REPORT.md`: reports (docs).

## Execution facts

- Valence: lane-d Proven (pure deterministic doctrine mapping); the rest
  Candidate (network-touching probes, prototypes, unverified harnesses).
- lane-a fetches JWKS (egress-allowlist: NVIDIA endpoints); lane-b is
  read-only discovery; lane-c spawns confined subprocesses (process:
  subprocess-only with confinement flags).
- kill: probes/executors are bounded runs; suspend drains, kill = SIGTERM,
  final receipt from the adapter.
