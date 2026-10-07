# LANE D — UNTESTED-live list

Everything in `doctrine.py` is validated against **synthetic fixtures only**
(hand-written dicts in `fixtures/`, never fetched). Per REPORT.md, no Kubernetes
cluster is reachable from this cell, so the following can only be validated
against a real cluster. Nothing here was probed — no discovery, no scanning,
no contact attempted.

## Needs a real cluster + credentials

1. **API reachability + auth**: kubeconfig or ServiceAccount token installed in
   the VM (REPORT.md "What Zackary needs to provide", items 1–3).
2. **resourceVersion behavior**: confirm RVs are decimal etcd revisions in
   practice; confirm non-integer RVs never occur (our `_rv_int` REJECT path is
   currently fixture-only).
3. **Watch stream semantics**: real BOOKMARK events, `resourceVersion` progress
   markers, reconnect/re-list behavior; confirm a watch event carries no
   authority (doctrine says observation; live stream must not smuggle warrant).
4. **Controller-written fields**: `ownerReferences` as written by
   controller-manager/kubelet (not hand-shaped); status/conditions write paths.
5. **RBAC reality**: `map_authorization` records policy claims. Whether a
   binding actually grants requires the authz API (e.g. SelfSubjectRulesReview)
   — and even then, this module must still never emit AUTHORIZED; the grant
   decision belongs to the authority layer, which does not exist yet.
6. **Events/audit surface**: volume, retention, and whether event binding
   (`involvedObject.uid`) is reliable under load.
7. **Mutation race**: `check_mutation_between_observation_and_decision` codifies
   the Lane-G cross-system attack; needs a live watch+read race to confirm the
   RV comparison catches real interleavings (including RV reuse after compaction).
8. **Secrets metadata-only**: confirm the API server's list path never returns
   `data` when only metadata is requested, and that our fixture REJECT path
   matches real API shapes (e.g. `immutable`, `creationTimestamp` presence).
9. **Phase/state vocabulary**: `_K8S_PHASES` and container-state shapes against
   real kubelet output (e.g. new waiting reasons, ephemeral containers).

## Explicit non-goals (not attempted, not implied)

- No cluster discovery, port scanning, DNS probing, or credential hunting was
  performed in building this module; none is authorized by this task.
- `ESTABLISHED` verdicts establish *record consistency*, never cluster truth.
- `AUTHORIZED` remains un-emittable by construction; no live test may change that.
