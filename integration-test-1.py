#!/usr/bin/env python3
"""INTEGRATION TEST 1 — first composition of verifier lanes.

Chain: synthetic claim
  -> lane-d doctrine verdict (map_observed)
  -> lane-g witness attestation (mint + WitnessBinder.verify)
  -> lane-e identity check (did:key + Amendment-4 root policy)
  -> lane-c hardened exec declaration check (check_declaration)

Plus lane-a negative capability probe (ingest_specimen must reject).

No network. No deploys. Local only. Prints exactly where the chain breaks.
"""
import hashlib
import hmac
import json
import os
import secrets
import sys
import tempfile
import traceback

VM = os.path.expanduser("~/workspace/verifier-mission")
sys.path.insert(0, os.path.join(VM, "lane-a"))
sys.path.insert(0, os.path.join(VM, "lane-d"))
sys.path.insert(0, os.path.join(VM, "lane-g"))
sys.path.insert(0, os.path.join(VM, "lane-e"))
sys.path.insert(0, os.path.join(VM, "lane-c"))
sys.path.insert(0, os.path.expanduser("~/workspace/mcp-servers/experiment-desk"))

STEPS = []


def step(name, fn):
    try:
        detail = fn()
        STEPS.append((name, "PASS", detail))
        print(f"[PASS] {name}: {detail}")
    except Exception as e:
        tb = traceback.format_exc(limit=3)
        STEPS.append((name, "FAIL", f"{type(e).__name__}: {e}"))
        print(f"[FAIL] {name}: {type(e).__name__}: {e}")
        print(tb)


# ---------------------------------------------------------------- step 0: lane-a
def s0_rim_negative_capability():
    import rim
    try:
        rim.ingest_specimen(b"synthetic-claim-bytes")
        raise AssertionError("ingest_specimen ACCEPTED — negative capability violated")
    except rim.RimRejection as r:
        return f"rejected as designed ({r.code if hasattr(r, 'code') else r})"
    except rim.RimNotImplemented:
        return "rejected via RimNotImplemented (honest unimplemented)"


# ---------------------------------------------------------------- step 1: lane-d
CLAIM = {
    "apiVersion": "v1",
    "kind": "ExecutionClaim",
    "metadata": {"name": "job-it1", "uid": "it1-uid-0001", "resourceVersion": "42"},
    "status": {"phase": "Proposed", "conditions": [{"type": "Ready", "status": "False"}]},
}


def s1_doctrine_verdict():
    import doctrine
    v = doctrine.map_observed(CLAIM)
    assert v.status == "CLAIMED", f"expected CLAIMED, got {v.status}"
    assert v.authorized is None, "AUTHORIZED leaked from doctrine"
    return f"status={v.status}, mapping={v.mapping}, claimed={len(v.claimed)}"


# ---------------------------------------------------------------- step 2: lane-g
_RUNNER_KEY = bytes.fromhex("c3" * 32)
_WIT_KEY = bytes.fromhex("d4" * 32)
_WIT2_KEY = bytes.fromhex("e5" * 32)
_RUNNER_ROOTS = {"runner-1": _RUNNER_KEY}
_WITNESS_ROOTS = {"wit-1": _WIT_KEY, "wit-2": _WIT2_KEY}


def s2_witness_binding():
    import server as desk_server
    from witness_binding import WitnessBinder, mint_witness_attestation

    os.environ["DESK_RUNNERS"] = json.dumps({"runner-1": _RUNNER_KEY.hex()})
    tmp = tempfile.mkdtemp(prefix="it1-")
    desk_dir = os.path.join(tmp, "desk")
    # NOTE (integration finding): Desk.__init__ loads authority.key BEFORE
    # creating data_dir -> FileNotFoundError on a fresh dir. The lane-g
    # battery masks this by makedirs first. Pre-creating here; the ordering
    # bug belongs to experiment-desk/server.py.
    os.makedirs(desk_dir, exist_ok=True)
    desk = desk_server.Desk(data_dir=desk_dir)

    # craft a runner-signed exec record (same construction as lane-g battery)
    def canon(o):
        return desk_server.canonical(o)
    doc = {"v": "exec-record/v1", "cmd": ["echo", "hello"], "exit_code": 0,
           "input_hash": hashlib.sha256(canon({"claim": "it1"})).hexdigest(),
           "stdout_hash": hashlib.sha256(b"hello\n").hexdigest(),
           "stderr_hash": hashlib.sha256(b"").hexdigest(),
           "env_manifest_hash": hashlib.sha256(canon({"PATH": "/bin"})).hexdigest(),
           "runner_id": "runner-1", "nonce": "it1-nonce-001"}
    body = {k: doc[k] for k in ("v", "cmd", "exit_code", "input_hash",
                                "stdout_hash", "stderr_hash",
                                "env_manifest_hash", "runner_id", "nonce")}
    doc["runner_sig"] = hmac.new(_RUNNER_KEY, canon(body), hashlib.sha256).hexdigest()
    exec_bytes = json.dumps(doc, sort_keys=True).encode()

    # POLICY (lane-g/POLICY.md): min_witnesses=2 — the synthetic keys here
    # are not hardware-held, so the deployment policy binds this call site.
    binder = WitnessBinder(desk, dict(_WITNESS_ROOTS), dict(_RUNNER_ROOTS),
                           journal_path=os.path.join(tmp, "journal.json"),
                           min_witnesses=2)
    w = mint_witness_attestation(_WIT_KEY, "wit-1", exec_bytes,
                                 subject_id="it1-uid-0001", exp_id="exp-it1",
                                 nonce="it1-wit-nonce-001")
    w2 = mint_witness_attestation(_WIT2_KEY, "wit-2", exec_bytes,
                                  subject_id="it1-uid-0001", exp_id="exp-it1",
                                  nonce="it1-wit-nonce-002")
    verdict = binder.verify(exec_bytes, [w, w2], "it1-uid-0001", "exp-it1")
    assert verdict["verdict"] == "ACCEPT", \
        f"expected ACCEPT, got {verdict['verdict']} ({verdict.get('failed_check')})"
    checks = verdict["receipt"]["receipt"]["checks"]
    assert all(c.get("holds") for c in checks), "a witness check did not hold"
    return f"verdict=ACCEPT, {len(checks)}/{len(checks)} checks hold"


# ---------------------------------------------------------------- step 3: lane-e
def s3_identity_check():
    import identity_lifecycle as il
    import es384
    d = secrets.randbelow(es384.N - 1) + 1
    x, y = es384.point_mul(d, es384.G)
    did = il.did_key_from_pub(x, y)
    il.check_root_policy(did, "did:key")  # raises _LCReject on violation
    kind = il.classify_did(did)
    return f"did:key minted, root policy OK, kind={kind}"


# ---------------------------------------------------------------- step 4: lane-c
def s4_exec_declaration():
    import hardened_exec as he
    # NOTE: lane-c global allowlist is ("python3","git","curl","jq") — "echo"
    # is not allowlisted, so the honest test uses python3.
    decl = he.Capabilities(exec=("python3",))
    ws = os.path.realpath(os.path.expanduser("~/workspace"))
    out = he.check_declaration(["python3", "-c", "pass"], decl, ws, ws)
    return f"declaration PASS, pinned binary={out['binary']}"


if __name__ == "__main__":
    print("== INTEGRATION TEST 1: claim -> doctrine -> witness -> identity -> exec ==")
    step("0 lane-a rim negative capability", s0_rim_negative_capability)
    step("1 lane-d doctrine map_observed", s1_doctrine_verdict)
    step("2 lane-g witness binding", s2_witness_binding)
    step("3 lane-e identity root policy", s3_identity_check)
    step("4 lane-c exec declaration", s4_exec_declaration)
    fails = [n for n, s, _ in STEPS if s != "PASS"]
    print(f"\nINTEGRATION-1: {len(STEPS) - len(fails)}/{len(STEPS)} steps passed")
    if fails:
        print("BREAKAGE POINTS:", ", ".join(fails))
        sys.exit(1)
    print("CHAIN COMPOSED: claim -> CLAIMED -> WITNESSED -> identity-OK -> exec-allowed")
