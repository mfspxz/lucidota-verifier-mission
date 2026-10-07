# LANE F — Evidence/Receipt Integration Layer

**STAGED — NOT ACTIVE.** This directory contains integration code that is
built and tested but *not wired into any live path*. Every entry point
raises `IntegrationInactiveError` unless `LANEF_INTEGRATION_ACTIVE=1` is
set explicitly. No live file (Exchange worker, governor, desk, receipt
server) references this lane — proven by the wiring-audit test (T10).

Activation requires: lanes E+G green **and** separate authorization from
Zackary. See `CHANGE-CONTROL.md` activation checklist.

## Contents

| File | What it is |
|---|---|
| `integration/adapters.py` | Adapter registry, 7-question intake, rejection→receipt minting, claim-kind enforcement, staged verifier contract, 26-test self-test |
| `integration/trust_domains.py` | Declared trust domains (data only — declarations, not roots) |
| `ARCHITECTURE-MAP.md` | Pipeline node → component → guarding-invariant map; NVAT mapping; sibling-lane plug points; honest gaps |
| `CHANGE-CONTROL.md` | Append-only change log with trust-root/permission/mutation accounting per change |
| `README.md` | This file |

## The 7 questions (lane-F-stipulated, 2026-10-06)

1. WHO observed it? → `evidence.observer`
2. WHAT was observed (raw)? → `evidence.observation`
3. WHEN observed / until when valid? → `evidence.observed_at` / `payload.not_after`
4. WHICH trust domain? → `evidence.trust_domain` (registry key)
5. HOW captured? → `evidence.capture_mechanism` (adapter-stamped)
6. WHAT warrants the kind label — declared or established? → `kind_declared` / `kind_established` / `kind_warrant`
7. WHAT would falsify it? → `evidence.falsifier` / `payload.not_after`

Missing answer → rejection → receipt (status REFUTED, kind OBSERVATION).

## Run the tests

```
cd ~/workspace/verifier-mission/lane-f && python3 integration/adapters.py
```

Expected: `26/26 passed`.
