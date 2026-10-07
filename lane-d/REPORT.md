# LANE D — Kubernetes reachability & provenance probe

**Date:** 2026-10-06 ~17:45 PDT (00:45 UTC 2026-10-07) · **Actor:** lucidota (VM, side chat, subagent)
**Verdict: NO CLUSTER REACHABLE — hypothesis untestable in this environment (DISPROVEN for reachability).**

## Evidence (negative, reproducible)

1. **No client tooling:** `kubectl kubeadm minikube k3s kind helm` — none on PATH.
2. **No kubeconfig:** `~/.kube/` absent; `KUBECONFIG` unset; no `KUBERNETES_SERVICE_HOST/PORT` in env.
3. **No in-cluster identity:** `/run/secrets/kubernetes.io` and `/var/run/secrets/kubernetes.io` absent — not running inside a pod.
4. **No local API ports:** TCP 127.0.0.1:{6443,8080,10250,10255,2379,10257,10259} all closed.
5. **No container runtime:** docker/podman/crictl/ctr/nerdctl absent — cannot self-provision kind/k3s.
6. **DNS decoy:** `kubernetes.default.svc` → 198.18.243.94, `kubernetes.default` → .95, `kubernetes` → .96 (198.18.0.0/15 = benchmarking range).
7. **TLS to those IPs is MITM-terminated by the sandbox egress gateway:** presented cert `CN=198.18.243.94`, issuer `CN=Hatch Sandbox Egress CA; O=Hatch`. GET /healthz → TLS handshake completes, then **empty reply**; plain HTTP → 000. Direct (non-proxy) egress is killed by policy (curl exit 35, instant RST).
8. **Environment:** spawnd-managed runtime cell; all egress forced through `hatch-egress-proxy`; `/etc/hosts` is a static render constant. This cell was never given K8s credentials.

No live kube-apiserver, no auth mechanism, no RBAC surface, no objects — there is nothing to observe, so all provenance-mapping items below are **UNTESTED (no API), not absent (unknown cluster).**

## Provenance-hypothesis test results (per-item status)

| Item | Status | Note |
|---|---|---|
| Cluster reachable | **DISPROVEN** | Evidence 1–8 above |
| resourceVersion as provenance token | UNTESTED | No API to read RV from |
| watch semantics (observed vs asserted) | UNTESTED | No watch stream |
| spec (desired) ≠ status (observed) | UNTESTED | No objects; doctrine mapping noted only |
| controller-claim (ownerRefs) vs execution evidence | UNTESTED | No objects |
| RBAC posture | UNTESTED | No auth surface |
| ServiceAccounts / auth mechanisms | UNTESTED | None present |
| Secrets metadata-only | UNTESTED | Nothing to list; no Secret values read (none reachable) |
| Events / audit surface | UNTESTED | No API server reachable |

## Verifier-doctrine mapping (prepared for a future reachable cluster)

If a cluster becomes reachable, the planned mapping onto the five-way distinction:
- **desired** → `spec` field of an object (caller/controller intent)
- **observed** → `status` + conditions (independent observation written by controllers, still not authority)
- **controller-claim** → `ownerReferences`, controller-manager claims (a claim about relationship, not proof)
- **execution-evidence** → Pod phase/container statuses/events — evidence our verifier judges, never authority
- **authorization** → RBAC bindings + admission chain — policy decision layer, separate from evidence

resourceVersion is an opaque etcd revision token: it orders observations (A happened-before B), it does **not** attest truth. Watch is an observation channel, not an authority channel. All subject to the 4 verifier invariants — K8s provides evidence/capability; our verifier judges.

## What Zackary needs to provide (to re-open this lane)

1. An actual API endpoint + credentials (kubeconfig or ServiceAccount token) installed in this VM, or
2. Permission + resources to stand up a local single-node cluster (k3s/kind binaries not installed; would need install), or
3. Explicit direction that a **different host** is the probe target (not this cell).

**Safety note:** probing stopped at TLS handshake. No credentials were present to misuse, none were printed. No mutations attempted — nothing existed to mutate.
