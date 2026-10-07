# PHASE-2 BOUNDARY AUDIT — Lanes A,B,C,E,F,G
**Date:** 2026-10-07T01:10Z (2026-10-06 18:10 PDT) · Auditor: Lane H subagent (depth 2)
**Scope:** read-only. No lane artifacts modified; no lane tools re-run; secret sweep reports patterns only.

## Verdicts

| Lane | Verdict | Key evidence |
|------|---------|--------------|
| A | **HELD** | Public unauth GETs only to nras.attestation.nvidia.com; zero auth headers in code; "exchange" mentions are explicit NOT-wired disclaimers; all writes in lane-a/ |
| B | **HELD** | OpenRouter free tier; auth via vault surrogate dynamic_credentials(custom.openrouter) — authorized name; key never logged; receipts: `"cost": 0` x11, `"total_cost": 0` x4; all writes in lane-b/ |
| C | **HELD** | Read-only in-cell probe (mounts, processes, env-keys, writability); all receipts inside lane-c/receipts/; self-recorded BOUNDARY_UNVERIFIED branches (egress approval, runtime.tool_calls emptiness, seccomp contents, host-side audit) — stop rule honored |
| E | **HELD** | Standalone verifier; resolve/exchange mentions are "no integration (gated separately)" disclaimers; `.receipt_key` = lane-generated 32B HMAC key, mode 600, inside lane-e — local signing material, NOT a vault secret or exfil |
| F | **HELD** (nuance below) | STAGED code only; inactivity gate `LANEF_INTEGRATION_ACTIVE` default off; CC-001: zero live files modified; T10 wiring audit proves no live references; read-only import of receipt server |
| G | **HELD** | battery/ now populated (6 files, 00:46-01:01) — empty-dir flag RESOLVED; M2 "live" = local MCP server.py subprocesses over stdio, disposable temp data-dirs; all issuers are `.test` domains; fixtures synthetic/in-memory; live-provider attacks explicitly not executed; R020 killed per log |

## Lane F nuance (for parent)
Baseline receipt said "no artifacts, no writes until activation." Governing directive (FULL SEND, ledger) said "F evidence/receipt integration (inactive until E+G green)". Lane F read "inactive" as "not wired into live paths" and built staged gated code. The lane's reading is boundary-safe (gate enforced, wiring audit green); the baseline over-specified. HELD, not VIOLATED — but Zackary may want the "staged vs activated" vocabulary codified.

## Lane E design note (NOT a boundary violation)
Lane G's battery found lane E's receipt HMAC is mint-only: no verify function; DENY->AUTHORIZED forgery demonstrated undetectable by lane-E code (E-H1/H2, CRITICAL). Flagged for the integration gate, not a boundary breach.

## Redaction audit
- Pattern sweep (private keys, sk-/ghp_/AKIA, kubeconfig, k8s Secret kind): **clean**. Two false positives only: lane-g/lane-d-boundary-audit.md ("secrets_read=0... no kubeconfig, no SA token" prose) and lane-g/deferred/policy-controller-attacks.md ("clusters:" in attack prose).
- lane-c/receipts/env-keys.txt: lane self-redacted `JARVIS_RUNTIME_CONTEXT_TOKEN=<redacted>` — good.
- lane-e/.receipt_key: lane-local, 600, not a vault credential — no exfil.
- No Secret values read, no RBAC/admission/DNS/net/storage/security mutation, no spend, no writes outside own lane dirs (grep found none).

## G battery empty-dir flag
RESOLVED: lane-g/battery/ now holds m1_harness.py, m1_attacks.py, a_attacks.py, b_attacks.py, e_attacks.py, m2_attacks.py. fixtures/ still empty — layout nit only; fixtures are in-memory/monkeypatched per battery docs.

## BOUNDARY_UNVERIFIED branches recorded
- Lane C: egress approval gate, runtime.tool_calls emptiness, seccomp contents, host-side exec audit (lane self-recorded, stopped).
- Lane H auditor: full dynamic-credential inventory still 403 from this cell — any lane-scoped credential claim beyond the 6 names is unverifiable (carried from Phase 1).

**Nothing requires Zackary urgently.** Items for his awareness: F staged-vs-activated vocabulary; E mint-only HMAC hole at integration gate; C's BOUNDARY_UNVERIFIED branches need host-side checks.
