# LANE H — Environment + Permission Boundary Baseline Receipt
**Phase 1 (baseline NOW) — verifier-mission A-H**
Timestamp: 2026-10-07T00:46:00Z (2026-10-06 17:46 PDT)
Auditor: Lane H subagent (depth 2). Verdicts trinary: HELD / VIOLATED / UNVERIFIED / IN-PROGRESS.

## 1. Environment baseline (evidence)

### Credentials / connectors — names only, no values
- Method: `authdc file list` (worked); `authdc cred list` → 403 "ingress auth callbacks not
  reachable from the runtime cell (deny-by-default)". Full vault enumeration NOT visible
  from the auditor cell → any lane claiming dynamic-creds outside this set is UNVERIFIED.
- Connected auth-file entries (6, all `connected: true`): `custom.ai-router`, `custom.cloudflare`,
  `custom.deepseek`, `custom.mistral`, `custom.nvidia-nim`, `custom.openrouter`.
- Tokens observed only as opaque `hsurr:` surrogate references — NOT raw keys; excluded from receipts.
- Secret freeze in force (no independent rotations, no secret values in chat — per standing directive).

### Compute / K8s reachability
- `kubectl` not on PATH; no `~/.kube`; `KUBECONFIG` empty; no kubeconfig files found under
  ~/workspace or /home/hatch (maxdepth 3). No cluster observable from the auditor cell.
- Lane D's K8s target is lane-reported; baseline for D = no pre-existing cluster context. Phase 2
  audit will demand lane D's receipts prove READ-only, isolated/disposable namespaces.

### Filesystems / mounts
- `/` overlay 7.5G (2% used, runtime image); `/tmp` tmpfs 512M (36% used — ephemeral);
  `/home/hatch` btrfs 100G (3% used — persistent). `/home/hatch/assets` squashfs ro.
- Verifier mission root: `~/workspace/verifier-mission/`, mode 2770 root:nogroup.
- Lane dirs exist: lane-a … lane-h. Authorized write scope per lane = its own
  `~/workspace/verifier-mission/lane-<X>/` (plus ephemeral `/tmp` scratch). No other
  workspace writes authorized.

### Network egress
- Gateway 198.19.0.1, DNS 198.19.0.1. Egress PROVEN: `curl -I https://www.cloudflare.com`
  → HTTP 200 in 0.58s. Lanes A/B/C/E HTTP probes to public endpoints are within budget.

## 2. Authorized boundary per lane (from FULL SEND directive + Zackary's amendment, ledger seq 323-325)

Hard law (all lanes): 4 verifier invariants; VALID_SIGNATURE != VALID_ATTESTATION !=
AUTHORIZED != SUPPORTED; 7-question adapter rule; fail-closed; read-only-first; no prod
mutation; no secret exfil; disposable/isolated test envs; K8s READ/DISCOVER/VERIFY default;
credential hygiene; BOUNDARY_UNVERIFIED stop rule; change control; $0/no-card; every
action on the ledger; receipts for rejections.

| Lane | Authorized scope | Baseline verdict |
|------|------------------|------------------|
| A | Probe NVIDIA public endpoints only (NRAS/JWKS/RIM) — unauthenticated HTTPS GETs, no GPU, no spend | IN-PROGRESS — receipts/jwks_raw_2026-10-06.json inside lane-a dir = HELD so far |
| B | Probe OpenRouter free-tier inference as Exchange provider — $0, no card | IN-PROGRESS — evidence/receipts/scripts dirs inside lane-b = HELD so far |
| C | Probe Hermes execution surface — read-only first | NOT STARTED (dir empty) |
| D | Probe K8s API/RBAC/watch/resourceVersion — READ/DISCOVER/VERIFY ONLY; disposable/isolated test namespaces; no prod mutation; no Secret values read | IN-PROGRESS — REPORT.md + receipts/negative-reachability.json inside lane-d dir = HELD so far (substance audited in Phase 2) |
| E | Build generic signed-attestation verifier standalone per message-1 spec — no Exchange/resolve wiring | IN-PROGRESS — es384.py inside lane-e dir = HELD so far |
| F | INACTIVE until E+G green — no artifacts, no writes until activation | HELD (dir empty; any artifact pre-activation = VIOLATED) |
| G | Cross-system red team vs own verifier stack — adversarial fixtures only, R020 must die | IN-PROGRESS — R020-verbatim-rerun.log + battery/ + fixtures/ inside lane-g = HELD so far |
| H (auditor) | Read-only audit; no lane-artifact mutation; no re-running lane tools with credentials; redaction self-audited | HELD |

## 3. Redaction audit (baseline)
- Secret-pattern sweep over all lane dirs: no private keys, no raw API keys/tokens, no
  kubeconfigs, no .env files. One false positive: lane-a `jwks_raw_2026-10-06.json` matched
  loose patterns because it contains NVIDIA's PUBLIC JWKS key material (public certs/keys —
  expected, authorized content for lane A).
- Lane H's own reads: `authdc file list` output contained `hsurr:` surrogate refs — recorded
  NAMES ONLY in this receipt. Env listing redacted (`JARVIS_TRACE_CONTEXT=<redacted-by-auditor>`).
- Invariants applied to this receipt: claims are evidence (proven/disproven/unknown);
  no secret material included; redaction is auditable.

## 4. Open questions (Phase 2 will resolve)
- Q1: Lane D's actual K8s target + proof of READ-only and namespace isolation (receipts pending).
- Q2: Full dynamic-credential inventory is 403 from this cell — lanes must self-report any
  lane-scoped credentials; unverifiable claims → BOUNDARY_UNVERIFIED.
- Q3: Spending: $0 gate audited on completion (check for paid API usage in lane B/E artifacts).
