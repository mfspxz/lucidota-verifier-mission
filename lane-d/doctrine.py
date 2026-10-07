"""LANE D — verifier-doctrine mapping for Kubernetes provenance.

Pure, deterministic, testable. Synthetic fixtures only — this module has NEVER
touched a live cluster (REPORT.md: no cluster reachable from this cell), and it
never performs network I/O.

Canonical laws (INV1-INV4):
  INV1  Names don't create provenance.
  INV2  Assertions don't create evidence.
  INV3  Observation doesn't create authority.
  INV4  A verifier that cannot reject is not a verifier.

Claim-kind vocabulary (never collapsed):
  CLAIMED      — the material asserts X; the verifier records the assertion, has not judged it.
  ESTABLISHED  — the verifier mechanically checked a fact against the material and it held.
                 ESTABLISHED is about the check outcome (ordering, consistency, absence of
                 mutation), NEVER a truth claim about the cluster and NEVER an authority grant.
  AUTHORIZED   — NEVER emitted by this module (negative capability, structural).

Doctrine mapping (from REPORT.md):
  desired             -> spec (caller/controller intent)            CLAIMED
  observed            -> status + conditions (observation channel)  CLAIMED (still not authority)
  controller-claim    -> ownerReferences (claim of relationship)    CLAIMED (not proof)
  execution-evidence  -> pod phase / container statuses / events    judged -> ESTABLISHED or REJECT
  authorization       -> RBAC bindings + admission chain           CLAIMED (policy claims recorded;
                                                                   AUTHORIZED never emitted)

resourceVersion is an OPAQUE etcd revision token: it orders observations within one
object's lineage (A happened-before B); it does NOT attest truth (INV1/INV2).
A watch event is an observation, not a warrant (INV3).
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

VERIFIER_ID = "lane-d-doctrine/1.0"

INVARIANTS = (
    "INV1: names don't create provenance",
    "INV2: assertions don't create evidence",
    "INV3: observation doesn't create authority",
    "INV4: a verifier that cannot reject is not a verifier",
)

# AUTHORIZED is deliberately absent from this set. Adding it is a schema violation.
STATUSES = frozenset({"CLAIMED", "ESTABLISHED", "STALE", "REJECT", "SKEW", "UNKNOWN"})

_K8S_PHASES = frozenset({"Pending", "Running", "Succeeded", "Failed", "Unknown"})
_RBAC_KINDS = frozenset({"ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding", "ServiceAccount"})
_SECRET_TOP_KEYS = frozenset({"apiVersion", "kind", "metadata", "type", "immutable"})
_SECRET_META_KEYS = frozenset(
    {"name", "namespace", "uid", "resourceVersion", "labels", "annotations", "creationTimestamp"}
)


# --------------------------------------------------------------------------- #
# Verdict: the only output shape. AUTHORIZED is structurally un-emittable.     #
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class Verdict:
    """A receipt-carrying verdict with the CLAIMED/ESTABLISHED/AUTHORIZED split.

    `authorized` is typed None-only: any attempt to construct a Verdict with a
    non-None `authorized` raises. There is no code path in this module that can
    emit AUTHORIZED — negative capability, enforced by construction.
    """
    mapping: str
    status: str
    claimed: tuple = ()
    established: tuple = ()
    authorized: None = None
    receipt: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.authorized is not None:
            raise ValueError(
                "doctrine module cannot emit AUTHORIZED (negative capability)"
            )
        if self.status not in STATUSES:
            raise ValueError(f"unknown verdict status: {self.status!r}")


@dataclass(frozen=True)
class Provenance:
    """(resourceVersion, object-uid) provenance token pair."""
    resource_version: str
    uid: str


def _mint_receipt(mapping: str, decision: str, reason: str,
                  input_refs: dict, detail: dict) -> dict:
    return {
        "verifier": VERIFIER_ID,
        "ts": datetime.now(timezone.utc).isoformat(),
        "mapping": mapping,
        "decision": decision,
        "reason": reason,
        # input_refs carry names / uids / resourceVersions only — never secret values.
        "input_refs": input_refs,
        "detail": detail,
        "invariants": list(INVARIANTS),
        "authorized_emitted": False,
    }


def _identity(obj: dict) -> dict:
    md = (obj or {}).get("metadata", {}) or {}
    return {
        "kind": obj.get("kind"),
        "namespace": md.get("namespace"),
        "name": md.get("name"),
        "uid": md.get("uid"),
        "resourceVersion": md.get("resourceVersion"),
    }


def _prov_from(obj: dict) -> Optional[Provenance]:
    md = (obj or {}).get("metadata", {}) or {}
    rv, uid = md.get("resourceVersion"), md.get("uid")
    if rv is None or uid is None:
        return None
    return Provenance(resource_version=str(rv), uid=str(uid))


def _rv_int(rv: str) -> Optional[int]:
    try:
        return int(str(rv))
    except (TypeError, ValueError):
        return None


def _claim_str(identity: dict, what: str) -> str:
    return (
        f"{identity.get('kind')}/{identity.get('namespace')}/{identity.get('name')} "
        f"(uid={identity.get('uid')}, rv={identity.get('resourceVersion')}): {what}"
    )


# --------------------------------------------------------------------------- #
# Mapping 1: desired -> spec (caller/controller intent). CLAIMED, always.      #
# --------------------------------------------------------------------------- #

def map_desired(obj: dict) -> Verdict:
    """Intent asserted by caller/controller. The verifier cannot establish intent."""
    ident = _identity(obj)
    spec = (obj or {}).get("spec")
    if not ident["uid"] or spec is None:
        return Verdict(
            mapping="desired", status="REJECT",
            receipt=_mint_receipt("desired", "REJECT",
                "object lacks uid or spec — intent unrecordable (INV4)",
                ident, {}),
        )
    claim = _claim_str(ident, f"spec asserts desired state: {json.dumps(spec, sort_keys=True)}")
    return Verdict(
        mapping="desired", status="CLAIMED", claimed=(claim,),
        receipt=_mint_receipt("desired", "CLAIMED",
            "spec is intent asserted by controller/caller; verifier records, never establishes (INV2)",
            ident, {"spec_keys": sorted(spec.keys())}),
    )


# --------------------------------------------------------------------------- #
# Mapping 2: observed -> status + conditions. CLAIMED — still not authority.   #
# --------------------------------------------------------------------------- #

def map_observed(obj: dict) -> Verdict:
    """status/conditions are asserted by the observation channel (kubelet/controller
    writing status via the API server). An observation channel is not the verifier;
    what it reports stays CLAIMED until the verifier judges it (INV3)."""
    ident = _identity(obj)
    status = (obj or {}).get("status")
    if not ident["uid"] or status is None:
        return Verdict(
            mapping="observed", status="REJECT",
            receipt=_mint_receipt("observed", "REJECT",
                "object lacks uid or status — nothing observed (INV4)",
                ident, {}),
        )
    conditions = status.get("conditions", [])
    claim = _claim_str(ident, f"status asserts observed state (phase={status.get('phase')}, "
                             f"{len(conditions)} conditions)")
    return Verdict(
        mapping="observed", status="CLAIMED", claimed=(claim,),
        receipt=_mint_receipt("observed", "CLAIMED",
            "status/conditions asserted by observation channel; observation != authority (INV3)",
            ident, {"phase": status.get("phase"), "condition_types":
                    [c.get("type") for c in conditions if isinstance(c, dict)]}),
    )


# --------------------------------------------------------------------------- #
# Mapping 3: controller-claim -> ownerReferences. CLAIMED — not proof.         #
# --------------------------------------------------------------------------- #

def map_controller_claim(obj: dict) -> Verdict:
    """ownerReferences are a controller's CLAIM about a relationship (INV2:
    the assertion is not evidence of the relationship)."""
    ident = _identity(obj)
    refs = ((obj or {}).get("metadata", {}) or {}).get("ownerReferences")
    if not ident["uid"]:
        return Verdict(
            mapping="controller-claim", status="REJECT",
            receipt=_mint_receipt("controller-claim", "REJECT",
                "object lacks uid — claim unattributable (INV4)", ident, {}),
        )
    if not refs:
        return Verdict(
            mapping="controller-claim", status="CLAIMED",
            claimed=(_claim_str(ident, "no ownerReferences — claims no controller"),),
            receipt=_mint_receipt("controller-claim", "CLAIMED",
                "absence of ownerReferences recorded as the claim it is (INV2)",
                ident, {"owner_count": 0}),
        )
    claims = tuple(
        _claim_str(ident, f"claims owner {r.get('kind')}/{r.get('name')} "
                         f"(uid={r.get('uid')}, controller={r.get('controller')})")
        for r in refs if isinstance(r, dict)
    )
    return Verdict(
        mapping="controller-claim", status="CLAIMED", claimed=claims,
        receipt=_mint_receipt("controller-claim", "CLAIMED",
            "ownerReferences are relationship claims, not proof of control (INV2)",
            ident, {"owner_count": len(claims)}),
    )


# --------------------------------------------------------------------------- #
# Mapping 4: execution-evidence -> pod phase / container statuses / events.   #
# Evidence the verifier JUDGES: mechanically consistent -> ESTABLISHED        #
# (of the record, not of the cluster); inconsistent -> REJECT (INV4).          #
# --------------------------------------------------------------------------- #

def _container_state(cs: dict) -> tuple[str, str]:
    state = (cs or {}).get("state", {}) or {}
    if "running" in state:
        return ("running", "")
    if "waiting" in state:
        return ("waiting", (state.get("waiting") or {}).get("reason", ""))
    if "terminated" in state:
        t = state.get("terminated") or {}
        return ("terminated", f"{t.get('reason','')}/{t.get('exitCode','')}")
    return ("unknown", "")


def judge_execution_evidence(pod: Optional[dict], events: list) -> Verdict:
    ident = _identity(pod or {})
    if not pod or not ident["uid"]:
        return Verdict(
            mapping="execution-evidence", status="REJECT",
            receipt=_mint_receipt("execution-evidence", "REJECT",
                "no pod material to judge (INV4)", ident, {}),
        )
    status = pod.get("status", {}) or {}
    phase = status.get("phase")
    problems: list[str] = []
    if phase not in _K8S_PHASES:
        problems.append(f"phase {phase!r} not in known phase set")
    containers = status.get("containerStatuses", []) or []
    states = [_container_state(c) for c in containers if isinstance(c, dict)]

    if phase == "Running":
        for name, (st, reason) in zip(
                [c.get("name") for c in containers], states):
            if st == "terminated":
                problems.append(f"container {name!r} terminated while phase=Running")
        if containers and all(st == "unknown" for st, _ in states):
            problems.append("phase=Running but no container has a readable state")
    elif phase == "Succeeded":
        for name, (st, reason) in zip([c.get("name") for c in containers], states):
            if st != "terminated":
                problems.append(f"container {name!r} not terminated while phase=Succeeded")
    elif phase == "Failed":
        if not any(st == "terminated" for st, _ in states):
            problems.append("phase=Failed but no terminated container recorded")

    pod_uid = ident["uid"]
    bound = 0
    for ev in events or []:
        if not isinstance(ev, dict):
            problems.append("event is not an object")
            continue
        io = (ev.get("involvedObject") or {})
        if io.get("uid") != pod_uid:
            problems.append(
                f"event {ev.get('metadata', {}).get('name')!r} bound to uid "
                f"{io.get('uid')!r}, not pod uid {pod_uid!r}")
        else:
            bound += 1

    if problems:
        return Verdict(
            mapping="execution-evidence", status="REJECT",
            receipt=_mint_receipt("execution-evidence", "REJECT",
                "evidence record internally inconsistent — refused (INV4)",
                ident, {"problems": problems,
                        "phase": phase, "containers": len(containers),
                        "events_bound": bound}),
        )
    established = (
        f"evidence record mechanically consistent: phase={phase}, "
        f"{len(containers)} container statuses, {bound} events bound to uid={pod_uid}",
    )
    return Verdict(
        mapping="execution-evidence", status="ESTABLISHED", established=established,
        receipt=_mint_receipt("execution-evidence", "ESTABLISHED",
            "consistency established OF THE RECORD ONLY — not truth about the cluster (INV2); "
            "judgment is the verifier's, never the evidence's authority",
            ident, {"phase": phase, "containers": len(containers),
                    "events_bound": bound,
                    "container_states": [f"{s}/{r}" for s, r in states]}),
    )


# --------------------------------------------------------------------------- #
# Mapping 5: authorization -> RBAC bindings + admission chain.                 #
# Policy decision layer, SEPARATE from evidence. Recorded as claims;           #
# this module NEVER emits AUTHORIZED.                                         #
# --------------------------------------------------------------------------- #

def map_authorization(docs: list) -> Verdict:
    """RBAC/admission documents describe a policy decision layer. This module has
    no authority to grant or verify grants, so structures are recorded as CLAIMED
    and malformed ones are REJECTED. AUTHORIZED is un-emittable here by construction."""
    if not docs:
        return Verdict(
            mapping="authorization", status="REJECT",
            receipt=_mint_receipt("authorization", "REJECT",
                "no policy documents supplied (INV4)", {}, {}),
        )
    claims: list[str] = []
    problems: list[str] = []
    for d in docs:
        if not isinstance(d, dict):
            problems.append("policy document is not an object")
            continue
        kind, name = d.get("kind"), (d.get("metadata") or {}).get("name")
        if kind not in _RBAC_KINDS:
            problems.append(f"document {name!r} kind {kind!r} not an RBAC/admission shape")
            continue
        if kind in ("ClusterRoleBinding", "RoleBinding"):
            if not d.get("subjects") or not d.get("roleRef"):
                problems.append(f"binding {name!r} missing subjects or roleRef")
                continue
            rr = d["roleRef"]
            claims.append(
                f"binding {name!r} CLAIMS subjects "
                f"{[s.get('name') for s in d['subjects']]} may act as "
                f"{rr.get('kind')}/{rr.get('name')}")
        elif kind in ("ClusterRole", "Role"):
            claims.append(f"{kind} {name!r} CLAIMS rules: "
                          f"{json.dumps(d.get('rules', []), sort_keys=True)}")
        else:  # ServiceAccount
            claims.append(f"ServiceAccount {name!r} CLAIMS an identity exists")
    if problems:
        return Verdict(
            mapping="authorization", status="REJECT",
            receipt=_mint_receipt("authorization", "REJECT",
                "policy documents malformed — refused (INV4)",
                {}, {"problems": problems}),
        )
    return Verdict(
        mapping="authorization", status="CLAIMED", claimed=tuple(claims),
        receipt=_mint_receipt("authorization", "CLAIMED",
            "policy structures recorded as claims. AUTHORIZED is never emitted by this "
            "module; the policy decision belongs to the authority layer, separate from "
            "evidence (INV3).",
            {}, {"documents": len(claims)}),
    )


# --------------------------------------------------------------------------- #
# resourceVersion as provenance token: (resourceVersion, uid) tuples.          #
# Stale-RV rejection: observed RV < recorded RV -> STALE, not ESTABLISHED.     #
# --------------------------------------------------------------------------- #

def check_provenance(recorded: Provenance, observed: Provenance) -> Verdict:
    """Orders two observations of the same object lineage. uid mismatch means the
    object was deleted and recreated: different object, provenance broken -> REJECT."""
    refs = {"recorded": {"rv": recorded.resource_version, "uid": recorded.uid},
            "observed": {"rv": observed.resource_version, "uid": observed.uid}}
    if recorded.uid != observed.uid:
        return Verdict(
            mapping="provenance", status="REJECT",
            receipt=_mint_receipt("provenance", "REJECT",
                "uid mismatch: object deleted/recreated — provenance token does not "
                "transfer across identities (INV1)", refs, {}),
        )
    r_rv, o_rv = _rv_int(recorded.resource_version), _rv_int(observed.resource_version)
    if r_rv is None or o_rv is None:
        return Verdict(
            mapping="provenance", status="REJECT",
            receipt=_mint_receipt("provenance", "REJECT",
                "resourceVersion not orderable — opaque token unreadable, refuse (INV4)",
                refs, {}),
        )
    if o_rv < r_rv:
        return Verdict(
            mapping="provenance", status="STALE",
            receipt=_mint_receipt("provenance", "STALE",
                f"observed rv={o_rv} < recorded rv={r_rv}: observation predates baseline — "
                "STALE, not ESTABLISHED (INV1: the token orders, it does not attest)",
                refs, {"delta": r_rv - o_rv}),
        )
    return Verdict(
        mapping="provenance", status="ESTABLISHED",
        established=(f"rv ordering holds: observed rv={o_rv} >= recorded rv={r_rv} "
                     f"for uid={observed.uid}",),
        receipt=_mint_receipt("provenance", "ESTABLISHED",
            "mechanical ordering of opaque tokens within one lineage (INV1)",
            refs, {"delta": o_rv - r_rv}),
    )


# --------------------------------------------------------------------------- #
# Watch semantics: Bookmark/progress vs data events. A watch event is an      #
# observation, not a warrant.                                                 #
# --------------------------------------------------------------------------- #

_WATCH_TYPES = frozenset({"ADDED", "MODIFIED", "DELETED", "BOOKMARK"})


def classify_watch_event(event: dict) -> Verdict:
    etype = (event or {}).get("type")
    obj = (event or {}).get("object", {}) or {}
    ident = _identity(obj)
    if etype not in _WATCH_TYPES:
        return Verdict(
            mapping="watch", status="REJECT",
            receipt=_mint_receipt("watch", "REJECT",
                f"unknown watch event type {etype!r} — refused (INV4)",
                ident, {}),
        )
    if etype == "BOOKMARK":
        rv = ((obj.get("metadata")) or {}).get("resourceVersion")
        return Verdict(
            mapping="watch", status="CLAIMED",
            claimed=(f"watch BOOKMARK claims progress to rv={rv} (no object data)",),
            receipt=_mint_receipt("watch", "CLAIMED",
                "bookmark is a progress observation only — it warrants nothing (INV3)",
                ident, {"event_type": "BOOKMARK", "progress_rv": rv}),
        )
    claim = _claim_str(ident, f"watch {etype} observes object state")
    return Verdict(
        mapping="watch", status="CLAIMED", claimed=(claim,),
        receipt=_mint_receipt("watch", "CLAIMED",
            "a watch event is an observation, not a warrant: it may inform the verifier, "
            "never authorize it (INV3)",
            ident, {"event_type": etype}),
    )


# --------------------------------------------------------------------------- #
# Lane G cross-system attack, codified: object mutated between evidence        #
# capture and policy evaluation -> REJECT as STALE.                           #
# --------------------------------------------------------------------------- #

def check_mutation_between_observation_and_decision(
        evidence: Provenance, decision: Provenance) -> Verdict:
    """The decision must be evaluated against the SAME revision the evidence was
    captured from. Any RV change in between means the policy was evaluated on a
    different object state than the evidence describes -> REJECT as STALE."""
    refs = {"evidence": {"rv": evidence.resource_version, "uid": evidence.uid},
            "decision": {"rv": decision.resource_version, "uid": decision.uid}}
    if evidence.uid != decision.uid:
        return Verdict(
            mapping="mutation-check", status="REJECT",
            receipt=_mint_receipt("mutation-check", "REJECT",
                "uid mismatch between evidence and decision — different objects (INV1)",
                refs, {}),
        )
    if evidence.resource_version != decision.resource_version:
        return Verdict(
            mapping="mutation-check", status="REJECT",
            claimed=(f"object rv changed {evidence.resource_version} -> "
                     f"{decision.resource_version} between evidence capture and decision",),
            receipt=_mint_receipt("mutation-check", "REJECT",
                "STALE: object mutated between observation and decision — policy was "
                "evaluated on a different state than the evidence describes. "
                "Lane-G cross-system attack pattern, codified (INV2/INV4)",
                refs, {}),
        )
    return Verdict(
        mapping="mutation-check", status="ESTABLISHED",
        established=(f"no mutation: rv={evidence.resource_version} identical at capture "
                     f"and decision for uid={evidence.uid}",),
        receipt=_mint_receipt("mutation-check", "ESTABLISHED",
            "mechanical equality of opaque tokens — establishes absence of observed "
            "mutation, not truth (INV1)", refs, {}),
    )


# --------------------------------------------------------------------------- #
# Spec/status skew detector: desired != observed -> SKEW (neither promoted).   #
# --------------------------------------------------------------------------- #

def detect_spec_status_skew(desired: dict, observed: dict) -> Verdict:
    """Compares desired summary vs observed summary. Any difference is reported as
    SKEW — neither side is promoted; both stay at the claim level they arrived with."""
    skews: list[dict] = []
    if "replicas" in desired or "readyReplicas" in observed:
        d, o = desired.get("replicas"), observed.get("readyReplicas")
        if d != o:
            skews.append({"field": "replicas", "desired": d, "observed_ready": o})
    if "image" in desired or "image" in observed:
        if desired.get("image") != observed.get("image"):
            skews.append({"field": "image", "desired": desired.get("image"),
                          "observed": observed.get("image")})
    refs = {"desired": desired, "observed": observed}
    if skews:
        return Verdict(
            mapping="skew", status="SKEW",
            claimed=(f"desired={json.dumps(desired, sort_keys=True)}",
                     f"observed={json.dumps(observed, sort_keys=True)}"),
            receipt=_mint_receipt("skew", "SKEW",
                "desired != observed: reported as SKEW. Neither side promoted — "
                "desired stays CLAIMED (intent), observed stays CLAIMED (report) (INV2)",
                refs, {"skews": skews}),
        )
    return Verdict(
        mapping="skew", status="ESTABLISHED",
        established=("no spec/status skew detected across compared fields",),
        receipt=_mint_receipt("skew", "ESTABLISHED",
            "mechanical comparison found no differences — aligned, not true (INV2)",
            refs, {"skews": []}),
    )


# --------------------------------------------------------------------------- #
# Secrets: metadata-only shape. Any fixture containing secret data -> REJECT.  #
# --------------------------------------------------------------------------- #

def check_secret_fixture(secret: Optional[dict]) -> Verdict:
    """A Secret fixture may carry name/namespace/type and metadata ONLY.
    Presence of `data` or `stringData` means the fixture claims to hold secret
    values — the module refuses the whole FIXTURE (INV4) and records that no
    secret values were read."""
    if not isinstance(secret, dict) or secret.get("kind") != "Secret":
        return Verdict(
            mapping="secret", status="REJECT",
            receipt=_mint_receipt("secret", "REJECT",
                "not a Secret object — refused (INV4)", {}, {}),
        )
    md = secret.get("metadata", {}) or {}
    ident = {"kind": "Secret", "namespace": md.get("namespace"), "name": md.get("name"),
             "uid": md.get("uid"), "resourceVersion": md.get("resourceVersion")}
    if "data" in secret or "stringData" in secret:
        return Verdict(
            mapping="secret", status="REJECT",
            receipt=_mint_receipt("secret", "REJECT",
                "fixture contains secret data keys — values are never read, never "
                "logged, never data; the FIXTURE is rejected (INV4). "
                "Metadata-only shape required.",
                ident, {"forbidden_keys":
                        [k for k in ("data", "stringData") if k in secret]}),
        )
    bad_top = sorted(set(secret.keys()) - _SECRET_TOP_KEYS)
    bad_meta = sorted(set(md.keys()) - _SECRET_META_KEYS)
    if bad_top or bad_meta:
        return Verdict(
            mapping="secret", status="REJECT",
            receipt=_mint_receipt("secret", "REJECT",
                "Secret fixture carries non-metadata keys — refused (INV4)",
                ident, {"bad_top": bad_top, "bad_meta": bad_meta}),
        )
    return Verdict(
        mapping="secret", status="ESTABLISHED",
        established=(f"Secret {ident['namespace']}/{ident['name']} "
                     f"(uid={ident['uid']}) verified metadata-only",),
        receipt=_mint_receipt("secret", "ESTABLISHED",
            "metadata-only shape verified: name/namespace/type, never data values (INV2)",
            ident, {"type": secret.get("type"), "shape": "metadata-only"}),
    )


# --------------------------------------------------------------------------- #
# ownerReference cycle detection: controller loops -> UNKNOWN.                 #
# --------------------------------------------------------------------------- #

def detect_owner_reference_cycles(objects: list) -> Verdict:
    """Builds the ownerReference graph (uid -> owner uids). A cycle means the
    ownership claim is self-referential — the verifier cannot resolve it, so the
    verdict is UNKNOWN, not a guess (INV4)."""
    objs = [o for o in (objects or []) if isinstance(o, dict)]
    uid_of = {}
    edges = {}
    for o in objs:
        md = o.get("metadata", {}) or {}
        uid = md.get("uid")
        if not uid:
            continue
        uid_of[uid] = (o.get("kind"), md.get("namespace"), md.get("name"))
        owners = []
        for r in md.get("ownerReferences", []) or []:
            if isinstance(r, dict) and r.get("uid"):
                owners.append(r["uid"])
        edges[uid] = owners

    WHITE, GRAY, BLACK = 0, 1, 2
    color = {u: WHITE for u in uid_of}
    cycle: list = []

    def dfs(u, stack):
        color[u] = GRAY
        stack.append(u)
        for w in edges.get(u, []):
            if w not in color:
                continue  # owner outside the examined set: not our loop to judge
            if color[w] == GRAY:
                cycle.extend(stack[stack.index(w):] + [w])
                return True
            if color[w] == WHITE and dfs(w, stack):
                return True
        stack.pop()
        color[u] = BLACK
        return False

    for u in uid_of:
        if color[u] == WHITE and dfs(u, []):
            break

    if cycle:
        def label(u):
            kind, ns, name = uid_of.get(u, ("?", "?", "?"))
            return f"{kind}/{name}({u})"
        claim = ("ownership claim forms a cycle (controller loop): " +
                 " -> ".join(label(u) for u in cycle))
        return Verdict(
            mapping="ownerref-cycle", status="UNKNOWN", claimed=(claim,),
            receipt=_mint_receipt("ownerref-cycle", "UNKNOWN",
                "controller loop detected — ownership unresolvable; recorded as UNKNOWN, "
                "not guessed, not promoted (INV4)",
                {}, {"cycle": cycle}),
        )
    return Verdict(
        mapping="ownerref-cycle", status="ESTABLISHED",
        established=(f"ownerReference graph acyclic over {len(uid_of)} objects",),
        receipt=_mint_receipt("ownerref-cycle", "ESTABLISHED",
            "mechanical cycle check over examined objects (INV2)",
            {}, {"objects": len(uid_of)}),
    )
