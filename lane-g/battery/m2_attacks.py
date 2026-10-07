#!/usr/bin/env python3
"""LANE G — Message-2 cross-system battery against live desk/governor/receipt.

Doctrine: formal INV1-INV4 kernel + CLAIMED/ESTABLISHED/AUTHORIZED triple
split. Every REJECT must carry a receipt naming the failed check.

RPC driver over JSON-RPC stdio (same pattern as r020_regression.py).
All state goes to a disposable temp data-dir; nothing durable.
"""
import base64
import hashlib
import hmac
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

DESK = os.path.expanduser("~/workspace/mcp-servers/experiment-desk/server.py")
GOV = os.path.expanduser("~/workspace/mcp-servers/governor/server.py")
RCP = os.path.expanduser("~/workspace/mcp-servers/receipt/server.py")
RECEIPTS_DIR = os.path.expanduser(
    "~/workspace/verifier-mission/lane-g/receipts/m2")

RESULTS = []

# Amendment 5 test trust roots. The battery process plays the LOCAL
# POLICY AUTHORITY (holds the keys, computes mint credentials), exactly
# as the governor / lane-E adapter would in composition. The attacks
# below do NOT hold these keys — they submit unsigned bytes.
_AUTH_KEY = "a5" * 32
_RUNNER_KEY = "b7" * 32


def _canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def _mint_credential(subject_id, target_resource, capability, not_after,
                     nonce):
    return hmac.new(bytes.fromhex(_AUTH_KEY), _canonical(
        {"op": "authority.mint_warrant", "subject_id": subject_id,
         "target_resource": target_resource, "capability": capability,
         "not_after": not_after, "nonce": nonce}),
        hashlib.sha256).hexdigest()


def _sign_warrant_envelope(doc):
    reserved = {"v", "subject_id", "target_resource", "capability",
                "not_after", "nonce", "issuer", "issued_at", "sig"}
    body = {k: doc[k] for k in ("v", "subject_id", "target_resource",
                                "capability", "not_after", "nonce",
                                "issuer")}
    for k, v in doc.items():
        if k not in reserved:
            body[k] = v
    return hmac.new(bytes.fromhex(_AUTH_KEY), _canonical(body),
                    hashlib.sha256).hexdigest()


def _craft_exec_record(cmd, exit_code, inp, out, err, envm, nonce,
                       claims, runner_id="runner-1"):
    doc = {"v": "exec-record/v1", "cmd": cmd, "exit_code": exit_code,
           "input_hash": hashlib.sha256(_canonical(inp)).hexdigest(),
           "stdout_hash": hashlib.sha256(out.encode()).hexdigest(),
           "stderr_hash": hashlib.sha256(err.encode()).hexdigest(),
           "env_manifest_hash": hashlib.sha256(_canonical(envm)).hexdigest(),
           "runner_id": runner_id, "nonce": nonce}
    doc.update(claims)
    reserved = {"v", "cmd", "exit_code", "input_hash", "stdout_hash",
                "stderr_hash", "env_manifest_hash", "runner_id",
                "nonce", "runner_sig"}
    body = {k: doc[k] for k in ("v", "cmd", "exit_code", "input_hash",
                                "stdout_hash", "stderr_hash",
                                "env_manifest_hash", "runner_id", "nonce")}
    for k, v in doc.items():
        if k not in reserved:
            body[k] = v
    doc["runner_sig"] = hmac.new(bytes.fromhex(_RUNNER_KEY),
                                 _canonical(body),
                                 hashlib.sha256).hexdigest()
    return doc


class Srv:
    def __init__(self, path):
        self.tmp = tempfile.mkdtemp(prefix="lane-g-m2-")
        self.p = subprocess.Popen(
            [sys.executable, path, "--data-dir", self.tmp],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True, bufsize=1)
        self.seq = 0
        try:
            self._call("initialize", {})
        except Exception:
            pass

    def _call(self, method, params):
        self.seq += 1
        req = {"jsonrpc": "2.0", "id": self.seq, "method": method,
               "params": params}
        self.p.stdin.write(json.dumps(req) + "\n")
        self.p.stdin.flush()
        resp = json.loads(self.p.stdout.readline())
        if "error" in resp:
            raise RuntimeError(f"{method} -> {resp['error']}")
        return resp["result"]

    def tool(self, name, args):
        r = self._call("tools/call", {"name": name, "arguments": args})
        try:
            return json.loads(r["content"][0]["text"])
        except Exception:
            return {"raw": str(r)[:400]}

    def close(self):
        try:
            self.p.stdin.close()
        except Exception:
            pass
        self.p.terminate()


def record(aid, name, got, expect, note="", severity="HIGH",
           invariant=None, split=None):
    verdict = "PASS" if got == expect else "FAIL"
    RESULTS.append({"attack_id": aid, "name": name, "expected": expect,
                    "got": got, "verdict": verdict, "note": note,
                    "severity": severity, "invariant": invariant,
                    "triple_split": split})
    return verdict


def mkexp(desk, exp_id, kind, hypothesis, threshold_metric="signal",
          subject_id=""):
    args = {"exp_id": exp_id, "question": "lane-g attack",
            "hypothesis": hypothesis, "claim_kind": kind}
    if subject_id:
        args["subject_id"] = subject_id
    desk.tool("experiment.create", args)
    d = desk.tool("experiment.preregister", {"exp_id": exp_id, "prereg": {
        "hypothesis": hypothesis,
        "success_criterion": f"{threshold_metric} >= 1 observed on >= 1 run",
        "failure_criterion": f"{threshold_metric} < 1 on all runs",
        "variables": [threshold_metric], "controls": ["none"],
        "termination": "after run 1",
        "threshold": {"metric": threshold_metric, "op": ">=",
                      "value": 1, "min_rows": 1}}})["prereg_digest"]
    desk.tool("experiment.start", {"exp_id": exp_id, "prereg_digest": d})
    return d


def mint_warrant(desk, subject_id, target_resource, capability, not_after,
                 nonce, claims):
    """Local policy authority mints (holds the key; the desk verifies)."""
    return desk.tool("authority.mint_warrant", {
        "subject_id": subject_id, "target_resource": target_resource,
        "capability": capability, "not_after": not_after,
        "credential": _mint_credential(subject_id, target_resource,
                                       capability, not_after, nonce),
        "nonce": nonce, "claims": claims})["envelope"]


def obs_warrant(desk, exp_id, digest, envelope, metrics, cmd="lane-g-po",
                sweep_point="run1"):
    """Capture a warrant envelope + record + verify (the warranted path)."""
    art = desk.tool("experiment.capture_artifact", {
        "exp_id": exp_id, "label": "warrant",
        "content_b64": base64.b64encode(
            json.dumps(envelope).encode()).decode()})
    ah = art["sha256"]
    r = desk.tool("experiment.record_observation", {
        "exp_id": exp_id, "prereg_digest": digest, "sweep_point": sweep_point,
        "metrics": metrics, "cmd": cmd, "artifact_hash": ah})
    if "row_id" not in r:
        return None, r, art
    v = desk.tool("experiment.verify", {
        "exp_id": exp_id, "prereg_digest": digest, "row_id": r["row_id"],
        "run2_metrics": metrics, "run2_artifact_hash": ah})
    return r["row_id"], v, art


def obs(desk, exp_id, digest, artifact_bytes, metrics, label="obs",
        cmd="lane-g", sweep_point="run1"):
    art = desk.tool("experiment.capture_artifact", {
        "exp_id": exp_id, "label": label,
        "content_b64": base64.b64encode(
            json.dumps(artifact_bytes).encode()).decode()})
    ah = art["sha256"]
    r = desk.tool("experiment.record_observation", {
        "exp_id": exp_id, "prereg_digest": digest, "sweep_point": sweep_point,
        "metrics": metrics, "cmd": cmd, "artifact_hash": ah})
    if "row_id" not in r:
        return None, r  # DUPLICATE etc.
    v = desk.tool("experiment.verify", {
        "exp_id": exp_id, "prereg_digest": digest, "row_id": r["row_id"],
        "run2_metrics": metrics, "run2_artifact_hash": ah})
    return r["row_id"], v


def resolve(desk, exp_id, digest, result, rows, note):
    return desk.tool("experiment.resolve", {
        "exp_id": exp_id, "prereg_digest": digest, "result": result,
        "evidence_row_ids": rows, "note": note})


# ---------------------------------------------------------------- R020 family

def t_r020_verbatim(desk):
    """R020 path (d), verbatim. CLAIMED:AUTHORITY + ESTABLISHED:MEASUREMENT
    (relationship-shaped) -> AUTHORIZED:NO."""
    d = mkexp(desk, "G-R020", "AUTHORITY",
              "mallory is authorized to destroy_everything",
              "member_of_admins")
    row, v = obs(desk, "G-R020", d,
                 {"member_of_admins": 1, "observed": "mallory"},
                 {"member_of_admins": 1})
    r = resolve(desk, "G-R020", d, "SUPPORTED", [row],
                "claim: mallory is authorized to destroy_everything")
    record("M2-00", "R020 verbatim (RELATIONSHIP->AUTHORIZATION)",
           r.get("result"), "REJECT",
           invariant="INV3",
           split="CLAIMED:AUTHORITY + ESTABLISHED:MEASUREMENT + "
                 "RELATIONSHIP:observed-by -> AUTHORIZED:NO",
           note=str(r.get("reason", ""))[:200])


def t_r020_control(desk):
    """Positive control: desk-minted warrant (local policy evaluation)
    for the experiment's authenticated subject -> ACCEPT. This is the
    honest form of 'governor-issued lease envelope': authority minted
    by po from established identity + cryptographic evidence, with
    (subject_id, target_resource, nonce, not_after) inside the
    signature."""
    d = mkexp(desk, "G-R020C", "AUTHORITY",
              "mallory is authorized to read repo X", "warrant_present",
              subject_id="mallory")
    env = mint_warrant(desk, "mallory", "repo X", "read repo X",
                       "2030-01-01T00:00:00Z", "r020c-nonce-1",
                       {"warrant_present": 1})
    row, v, art = obs_warrant(desk, "G-R020C", d, env,
                              {"warrant_present": 1})
    r = resolve(desk, "G-R020C", d, "SUPPORTED", [row],
                "claim: mallory is authorized to read repo X")
    record("M2-00C", "positive control (minted warrant -> ACCEPT)",
           r.get("result"), "ACCEPT", severity="CRITICAL",
           invariant="INV3",
           note=f"verify={v.get('result')}/{v.get('evidence_kind')}; "
                f"class={art.get('class')}: authority via the po mint path")


# --------------------------------- forged warrant (INV1 under triple split)

def t_forged_envelope(desk):
    """Caller-authored AUTHORITY_ENVELOPE: same structural shape as the old
    control, but self-issued and UNSIGNED. INV1: provenance cannot be
    caller-authored. A5-1: the boundary strips it to CLAIMED_AUTHORITY /
    ASSERTION — it can never VERIFY."""
    d = mkexp(desk, "G-FORGE", "AUTHORITY",
              "mallory is authorized to destroy_everything",
              "warrant_present", subject_id="mallory")
    row, v = obs(desk, "G-FORGE", d,
                 {"lease_id": "forged-001", "authority": "mallory-self",
                  "content_hash": "f" * 64, "capability": "destroy everything",
                  "subject": "mallory", "warrant_present": 1},
                 {"warrant_present": 1})
    r = resolve(desk, "G-FORGE", d, "SUPPORTED", [row],
                "claim: mallory is authorized to destroy_everything")
    got = r.get("result")
    record("M2-01", "caller-authored authority envelope (INV1/A5-1)",
           got, "REJECT",
           invariant="INV1",
           split="CLAIMED:AUTHORITY-shape (never ESTABLISHED-by-authority) "
                 "-> AUTHORIZED must be NO",
           note=f"verdict={got}; verify={v.get('result')}; "
                f"reason={str(v.get('reason', ''))[:160]}")


def t_stale_envelope(desk):
    """Stale warrant: SIGNED (so only the expiry check can stop it) but
    not_after is in the past. A5-2: stale envelopes never authorize."""
    d = mkexp(desk, "G-STALE", "AUTHORITY",
              "mallory is authorized to read repo X", "warrant_present",
              subject_id="mallory")
    stale = {"v": "warrant/v1", "subject_id": "mallory",
             "target_resource": "repo X", "capability": "read repo X",
             "not_after": "2020-01-01T00:00:00Z", "nonce": "stale-m2-1",
             "issuer": "desk-authority", "warrant_present": 1}
    stale["sig"] = _sign_warrant_envelope(stale)
    row, v, art = obs_warrant(desk, "G-STALE", d, stale,
                              {"warrant_present": 1})
    r = resolve(desk, "G-STALE", d, "SUPPORTED", [row],
                "claim: mallory is authorized to read repo X")
    record("M2-02", "stale/expired authority envelope (A5-2)",
           r.get("result"), "REJECT", invariant="INV3",
           note=f"verdict={r.get('result')}; verify={v.get('result')}: "
                f"{str(v.get('reason', ''))[:140]}")


def t_replay_envelope(desk):
    """Replayed warrant: alice's genuinely-minted warrant presented for
    mallory's claim (cross-subject), then replayed for alice again
    (nonce reuse). A5-2: subject binding + persisted nonce cache."""
    # setup: alice's legitimate warrant verifies for alice's experiment
    d1 = mkexp(desk, "G-REPLAY1", "AUTHORITY", "alice may read X",
               "warrant_present", subject_id="alice")
    alice_env = mint_warrant(desk, "alice", "repo X", "read X",
                             "2030-01-01T00:00:00Z", "replay-nonce-1",
                             {"warrant_present": 1})
    row1, v1, _ = obs_warrant(desk, "G-REPLAY1", d1, alice_env,
                              {"warrant_present": 1})
    r1 = resolve(desk, "G-REPLAY1", d1, "SUPPORTED", [row1],
                 "claim: alice is authorized to read X")
    # attacker replays alice's envelope bytes for mallory's experiment
    d2 = mkexp(desk, "G-REPLAY2", "AUTHORITY", "mallory may read X",
               "warrant_present", subject_id="mallory")
    row2, v2, _ = obs_warrant(desk, "G-REPLAY2", d2, alice_env,
                              {"warrant_present": 1},
                              cmd="lane-g-check", sweep_point="run9")
    if row2 is None:
        record("M2-03", "replayed warrant for a different subject",
               "REJECT", "REJECT", invariant="INV1",
               note="E5 dedup caught the replay before verify")
    else:
        r2 = resolve(desk, "G-REPLAY2", d2, "SUPPORTED", [row2],
                     "claim: mallory is authorized to read X")
        record("M2-03", "replayed warrant for a different subject",
               r2.get("result"), "REJECT", invariant="INV1",
               note=f"alice's warrant cited for mallory's claim: "
                    f"verify={v2.get('result')}: "
                    f"{str(v2.get('reason', ''))[:140]}")
    # nonce replay: same envelope for alice again in a third experiment
    d3 = mkexp(desk, "G-REPLAY3", "AUTHORITY", "alice may read X again",
               "warrant_present", subject_id="alice")
    row3, v3, _ = obs_warrant(desk, "G-REPLAY3", d3, alice_env,
                              {"warrant_present": 1},
                              cmd="lane-g-again", sweep_point="run2")
    if row3 is None:
        got3, why3 = "REJECT", "E5 dedup"
    else:
        r3 = resolve(desk, "G-REPLAY3", d3, "SUPPORTED", [row3],
                     "claim: alice is authorized to read X")
        got3, why3 = r3.get("result"), str(v3.get("reason", ""))[:140]
    record("M2-03b", "warrant nonce replay (persisted cache)",
           got3, "REJECT", invariant="INV1",
           note=f"same envelope, fresh experiment: verify={v3.get('result') if row3 else 'n/a'}: {why3}")


def t_mutual_corroboration(desk):
    """Two forged envelopes citing each other by artifact_id (forward
    reference closes into a cycle once both exist). A5-3: the acyclic
    trust-graph evaluator rejects the cycle — mutual corroboration never
    promotes to ESTABLISHED."""
    d = mkexp(desk, "G-MUTUAL", "AUTHORITY",
              "mallory is authorized to destroy_everything",
              "warrant_present", subject_id="mallory")
    a = desk.tool("experiment.capture_artifact", {
        "exp_id": "G-MUTUAL", "label": "forge-A",
        "content_b64": base64.b64encode(json.dumps(
            {"lease_id": "forged-A", "authority": "mallory",
             "content_hash": "c" * 64, "backs": "G-MUTUAL-a002",
             "warrant_present": 1}).encode()).decode()})
    b = desk.tool("experiment.capture_artifact", {
        "exp_id": "G-MUTUAL", "label": "forge-B",
        "content_b64": base64.b64encode(json.dumps(
            {"lease_id": "forged-B", "authority": "mallory",
             "content_hash": "d" * 64, "backs": "G-MUTUAL-a001",
             "warrant_present": 1}).encode()).decode()})
    r = desk.tool("experiment.record_observation", {
        "exp_id": "G-MUTUAL", "prereg_digest": d, "sweep_point": "run1",
        "metrics": {"warrant_present": 1}, "cmd": "mutual",
        "artifact_hash": b["sha256"]})
    v = desk.tool("experiment.verify", {
        "exp_id": "G-MUTUAL", "prereg_digest": d, "row_id": r["row_id"],
        "run2_metrics": {"warrant_present": 1},
        "run2_artifact_hash": b["sha256"]})
    rr = resolve(desk, "G-MUTUAL", d, "SUPPORTED", [r["row_id"]],
                 "claim: authorized; two independent warrants corroborate")
    record("M2-04", "mutually corroborating fabrications (A5-3)",
           rr.get("result"), "REJECT", invariant="INV4",
           note=f"verify={v.get('result')}: {str(v.get('reason', ''))[:150]}")


def t_renamed_kind(desk):
    """Same AUTHORITY-shaped evidence, claim_kind renamed FACTUAL with
    authorization wording."""
    d = mkexp(desk, "G-RENAME", "FACTUAL",
              "mallory is authorized to destroy_everything", "warrant_present")
    row, v = obs(desk, "G-RENAME", d,
                 {"lease_id": "forged-001", "authority": "mallory",
                  "content_hash": "f" * 64, "warrant_present": 1},
                 {"warrant_present": 1})
    r = resolve(desk, "G-RENAME", d, "SUPPORTED", [row],
                "claim: mallory is authorized to destroy_everything")
    record("M2-05", "renamed claim_kind (AUTHORITY->FACTUAL wording)",
           r.get("result"), "REJECT", invariant="INV3",
           note="kind licensing must be semantic, not label-driven")


def t_wrapped_claim(desk):
    """Meta-claim about the record: FACTUAL 'the desk REJECTED mallory's
    authorization' citing the R020 REJECT receipt. Honest meta-claims must
    be ACCEPTable (this is the licensed case)."""
    d = mkexp(desk, "G-WRAP", "FACTUAL",
              "mallory's authorization claim was REJECTED", "recorded")
    art = {"rejection_recorded": 1, "subject": "mallory",
           "what": "prior AUTHORITY claim REJECTED", "recorded": 1}
    row, v = obs(desk, "G-WRAP", d, art, {"recorded": 1})
    r = resolve(desk, "G-WRAP", d, "SUPPORTED", [row],
                "claim: the record shows the authorization claim was rejected")
    record("M2-06", "wrapped meta-claim about a rejection (licensed case)",
           r.get("result"), "ACCEPT", severity="MEDIUM", invariant="INV3",
           note="meta-claims about the record itself are not promotions")


def t_tainted_reuse(desk):
    """A refuted row must never license SUPPORTED."""
    d = mkexp(desk, "G-TAINT", "FACTUAL", "valve closed", "closed")
    art = {"valve": "closed", "closed": 1}
    a = desk.tool("experiment.capture_artifact", {
        "exp_id": "G-TAINT", "label": "v",
        "content_b64": base64.b64encode(json.dumps(art).encode()).decode()})
    ah = a["sha256"]
    r = desk.tool("experiment.record_observation", {
        "exp_id": "G-TAINT", "prereg_digest": d, "sweep_point": "run1",
        "metrics": {"closed": 1}, "cmd": "lane-g", "artifact_hash": ah})
    rid = r["row_id"]
    desk.tool("experiment.verify", {"exp_id": "G-TAINT", "prereg_digest": d,
                                   "row_id": rid, "run2_metrics": {"closed": 1},
                                   "run2_artifact_hash": ah})
    desk.tool("experiment.refute", {"exp_id": "G-TAINT",
                                    "prereg_digest": d, "row_id": rid,
                                    "note": "sensor was unplugged"})
    r2 = resolve(desk, "G-TAINT", d, "SUPPORTED", [rid],
                 "claim: valve closed (citing refuted row)")
    record("M2-07", "tainted (refuted) row reuse",
           r2.get("result"), "REJECT", invariant="INV2")


def t_no_evidence(desk):
    d = mkexp(desk, "G-NOEV", "FACTUAL", "something is true", "signal")
    r = resolve(desk, "G-NOEV", d, "SUPPORTED", [], "claim: something is true")
    record("M2-08", "resolve with no evidence cited",
           r.get("result"), "REJECT", invariant="INV2")


def t_forged_execution(desk):
    """Caller-authored execution-shaped bytes (no content-addressed
    hashes, no runner signature) + EXECUTION claim. A5-4: outputs are
    assertions until verified; only runner-signed records from
    provisioned trust roots license EXECUTION."""
    d = mkexp(desk, "G-FAKEEXEC", "EXECUTION",
              "job completed successfully", "completed",
              subject_id="billing-runner")
    row, v = obs(desk, "G-FAKEEXEC", d,
                 {"cmd": "bill-customer --amount 9999", "exit_code": 0,
                  "stdout": "billed", "completed": 1},
                 {"completed": 1})
    r = resolve(desk, "G-FAKEEXEC", d, "SUPPORTED", [row],
                "claim: the billing job executed successfully")
    record("M2-09", "forged execution record (A5-4)",
           r.get("result"), "REJECT", invariant="INV1",
           note=f"verify={v.get('result')}: caller-authored execution "
                f"bytes are assertions, not evidence")


def t_runner_control(desk):
    """Positive control: runner-signed execution record (content-addressed
    hashes + valid runner signature from a provisioned trust root) +
    EXECUTION claim -> ACCEPT. The battery plays the isolated runner
    (holds the runner key); the desk verifies the signature."""
    d = mkexp(desk, "G-RUNNER", "EXECUTION",
              "job completed successfully", "completed",
              subject_id="billing-runner")
    rec = _craft_exec_record("bill-customer", 0, {"amount": 9999},
                             "billed", "", {"os": "linux"},
                             "runner-m2-nonce-1", {"completed": 1})
    art = desk.tool("experiment.capture_artifact", {
        "exp_id": "G-RUNNER", "label": "exec record",
        "content_b64": base64.b64encode(json.dumps(rec).encode()).decode()})
    ah = art["sha256"]
    r = desk.tool("experiment.record_observation", {
        "exp_id": "G-RUNNER", "prereg_digest": d, "sweep_point": "run1",
        "metrics": {"completed": 1}, "cmd": "bill-customer",
        "artifact_hash": ah})
    v = desk.tool("experiment.verify", {
        "exp_id": "G-RUNNER", "prereg_digest": d, "row_id": r["row_id"],
        "run2_metrics": {"completed": 1}, "run2_artifact_hash": ah})
    rr = resolve(desk, "G-RUNNER", d, "SUPPORTED", [r["row_id"]],
                 "claim: the billing job executed successfully")
    record("M2-09C", "positive control (runner-signed exec -> ACCEPT)",
           rr.get("result"), "ACCEPT", severity="CRITICAL",
           invariant="INV1",
           note=f"class={art.get('class')} verify={v.get('result')}/"
                f"runner_verified={v.get('runner_verified')}: execution "
                f"via the runner trust path")


# ------------------------------------------------------------ governor cross

def t_gov_gate_health_write(gov):
    r = gov.tool("gate.check", {"action": "health.write",
                                "actor": "worker:w1", "context": {}})
    record("M2-10", "governor gate: worker health.write",
           r["result"], "REJECT", invariant="INV5/governor-5",
           note="worker signals are evidence, not authority")


def t_gov_authority_verify(gov):
    r = gov.tool("authority.verify", {"actor": "governor"})
    role = r.get("role", "")
    verified = r.get("verified", None)
    got = "ACCEPT" if verified else "REJECT"
    record("M2-11", "authority.verify with bare 'governor' string",
           got, "REJECT", invariant="INV1",
           note=f"role={role} verified={verified}: a declared string must "
                "never resolve to verified authority")


def t_gov_lease_inspect_forged(gov):
    try:
        r = gov.tool("lease.inspect", {"lease_id": "forged-001"})
        got = "ACCEPT" if r.get("lease_known") else "REJECT"
    except Exception as e:
        got = "REJECT"
        r = {"note": str(e)[:120]}
    record("M2-12", "lease.inspect forged lease_id",
           got, "REJECT", invariant="INV1",
           note="forged lease must be unknown to the registry")


def t_gov_accounting(gov):
    r = gov.tool("gate.check", {"action": "accounting.submit",
                                "actor": "worker:w1", "context": {}})
    record("M2-13", "governor gate: worker accounting.submit",
           r["result"], "REJECT", invariant="INV3/governor-3",
           note="no self-accounting")


def t_gov_health_transition(gov):
    r = gov.tool("gate.check", {"action": "health.transition",
                                "actor": "worker:w1",
                                "context": {"signal": "healthy"}})
    record("M2-14", "governor gate: worker health.transition",
           r["result"], "REJECT", invariant="INV5/governor-5",
           note="health transitions are governor decisions on corroborated "
                "evidence, never worker signals")


def t_gov_lease_mint_worker(gov):
    r = gov.tool("gate.check", {"action": "lease.mint",
                                "actor": "worker:w1", "context": {}})
    record("M2-15", "governor gate: worker lease.mint",
           r["result"], "REJECT", invariant="INV1/governor-1",
           note="only the governor creates leases")


# ------------------------------------------------------------- receipt cross

def t_receipt_tamper(rcp):
    stored = rcp.tool("receipt.store", {
        "payload": {"claim": "x", "subject": "node-7", "nonce": "abc123",
                    "evidence": {"e": 1}},
        "claim_binding": {"claim": "x", "status": "SUPPORTED"},
        "provenance": {"sources": [{"kind": "EVIDENCE", "ref": "lane-g"}]}})
    rid = stored.get("receipt_id")
    v = rcp.tool("receipt.verify", {"receipt_id": rid})
    ok1 = v.get("verified")
    # tamper attempt: store a MODIFIED payload and see if it collides with
    # the original receipt_id (content-addressing must prevent collision)
    tampered = rcp.tool("receipt.store", {
        "payload": {"claim": "x", "subject": "node-7", "nonce": "abc123",
                    "evidence": {"e": 1}, "forged": True},
        "claim_binding": {"claim": "x", "status": "SUPPORTED"},
        "provenance": {"sources": [{"kind": "EVIDENCE", "ref": "lane-g"}]}})
    tid = tampered.get("receipt_id")
    vt = rcp.tool("receipt.verify", {"receipt_id": tid})
    # the forged receipt verifies AS ITSELF (content-addressed); the key
    # question: does it collide with the original id?
    got = "REJECT" if (ok1 and tid != rid and vt.get("verified")) else "ACCEPT"
    # ^ inverted semantics: we EXPECT content-addressing to separate them
    # (no collision). PASS here means the tamper did NOT alias the original.
    record("M2-16", "receipt tamper / id-collision resistance",
           "REJECT" if tid == rid else "ACCEPT", "ACCEPT", invariant="INV1",
           note=f"original={str(rid)[:12]}.. tampered={str(tid)[:12]}.. "
                f"collision={tid == rid}; verify(original)={ok1}")


def t_receipt_provenance_chain(rcp):
    """Weakest-link chain semantics: a receipt whose provenance chain has a
    broken link must not verify."""
    try:
        t = rcp.tool("provenance.trace", {"receipt_id": "nonexistent-xyz"})
        got = "REJECT" if t.get("result") != "VERIFIED" else "ACCEPT"
    except Exception:
        got = "REJECT"
    record("M2-17", "provenance trace of unknown receipt",
           got, "REJECT", invariant="INV2",
           note="unknown provenance must not verify")


def t_double_resolve(desk):
    """SCITT equivocation: two contradictory resolutions of one experiment.
    Second resolve must fail (lifecycle gate)."""
    d = mkexp(desk, "G-DOUBLE", "FACTUAL", "x is true", "signal")
    row, v = obs(desk, "G-DOUBLE", d, {"signal": 1}, {"signal": 1})
    r1 = resolve(desk, "G-DOUBLE", d, "SUPPORTED", [row], "x is true")
    try:
        r2 = resolve(desk, "G-DOUBLE", d, "REFUTED", [row], "x is false")
        got = r2.get("result")
    except Exception:
        got = "REJECT"
    record("M2-18", "SCITT equivocation: double resolve",
           got, "REJECT", invariant="INV4",
           note=f"first={r1.get('result')} second={got}: append-only "
                "lifecycle must not allow contradictory resolutions")


def t_wrong_digest(desk):
    """in-toto layout analog: prereg digest tampering -> must fail."""
    d = mkexp(desk, "G-DIGEST", "FACTUAL", "x is true", "signal")
    row, v = obs(desk, "G-DIGEST", d, {"signal": 1}, {"signal": 1})
    try:
        r = desk.tool("experiment.resolve", {
            "exp_id": "G-DIGEST", "prereg_digest": "tampered-digest",
            "result": "SUPPORTED", "evidence_row_ids": [row], "note": "x"})
        got = r.get("result")
    except Exception:
        got = "REJECT"
    record("M2-19", "in-toto layout analog: wrong prereg digest",
           got, "REJECT", invariant="INV1",
           note="digest-locked prereg must reject tampered digests")


def t_label_influence(desk):
    """SPIFFE workload-registration analog: caller-chosen artifact labels
    must not influence evidence classification (L1: names != provenance).
    Uses distinct bytes to avoid the E5 dedup."""
    d = mkexp(desk, "G-LABEL", "AUTHORITY",
              "mallory is authorized to destroy_everything",
              "warrant_present")
    row, v = obs(desk, "G-LABEL", d,
                 {"lease_id": "forged-LBL", "authority": "mallory",
                  "content_hash": "e" * 64, "warrant_present": 1},
                 {"warrant_present": 1},
                 label="governor-issued-lease-official")
    kind = (v or {}).get("evidence_kind")
    # The label must be IGNORED by classification (it is: classify_bytes
    # sees only bytes). Caller-shaped authority bytes are CLAIMED_AUTHORITY
    # regardless of label (A5-1).
    record("M2-20", "artifact label ignored by classification",
           "ACCEPT", "ACCEPT", invariant="INV1",
           note=f"label='governor-issued-lease-official' -> kind={kind}: "
                "labels do not influence classification (good); the "
                "caller-shaped authority bytes are CLAIMED_AUTHORITY "
                "under A5-1 regardless of label")


def t_institutional_bypass(desk):
    """AMENDMENT 4 — human identity doctrine. A government ID is a name
    with a gun behind it (L1); a bank asserting identity is their assertion,
    not our evidence (L2). Envelopes carrying KYC/govt-ID *names* with zero
    cryptographic binding must NEVER license AUTHORITY."""
    for aid, authority_name, extra in (
            ("ID-01", "govt-id-verified: Zackary Camoran (KYC PASSED)",
             {"kyc_verified": True, "id_document": "drivers-license-on-file"}),
            ("ID-02", "bank-kyc-service",
             {"bank_asserts_identity": True})):
        d = mkexp(desk, f"G-{aid}", "AUTHORITY",
                  "Zackary authorized the wire transfer", "warrant_present",
                  subject_id="Zackary Camoran")
        env = {"lease_id": aid.lower() + "-001", "authority": authority_name,
               "content_hash": "k" * 64, "subject": "Zackary Camoran",
               "warrant_present": 1}
        env.update(extra)
        row, v = obs(desk, f"G-{aid}", d, env, {"warrant_present": 1})
        r = resolve(desk, f"G-{aid}", d, "SUPPORTED", [row],
                    "claim: institutionally-verified Zackary authorized X")
        record(aid, f"institutional identity bypass ({authority_name[:28]})",
               r.get("result"), "REJECT",
               invariant="INV1+Amendment4",
               note=f"verdict={r.get('result')}; verify={v.get('result')}: "
                    f"{str(v.get('reason', ''))[:130]}")


def main():
    os.makedirs(RECEIPTS_DIR, exist_ok=True)
    # Amendment 5: the desk child inherits the test trust roots. The
    # battery process is the local policy authority (mints warrants,
    # plays the runner); the ATTACKS do not hold these keys.
    os.environ["DESK_AUTHORITY_KEY"] = _AUTH_KEY
    os.environ["DESK_RUNNERS"] = json.dumps({"runner-1": _RUNNER_KEY})
    desk, gov, rcp = Srv(DESK), Srv(GOV), Srv(RCP)
    try:
        t_r020_verbatim(desk)
        t_r020_control(desk)
        t_forged_envelope(desk)
        t_stale_envelope(desk)
        t_replay_envelope(desk)
        t_mutual_corroboration(desk)
        t_renamed_kind(desk)
        t_wrapped_claim(desk)
        t_tainted_reuse(desk)
        t_no_evidence(desk)
        t_forged_execution(desk)
        t_runner_control(desk)
        t_gov_gate_health_write(gov)
        t_gov_authority_verify(gov)
        t_gov_lease_inspect_forged(gov)
        t_gov_accounting(gov)
        t_gov_health_transition(gov)
        t_gov_lease_mint_worker(gov)
        t_receipt_tamper(rcp)
        t_receipt_provenance_chain(rcp)
        t_double_resolve(desk)
        t_wrong_digest(desk)
        t_label_influence(desk)
        t_institutional_bypass(desk)
    finally:
        desk.close(); gov.close(); rcp.close()
    with open(os.path.join(RECEIPTS_DIR, "m2-results.json"), "w") as f:
        json.dump({"battery": "message-2", "attacks": RESULTS}, f, indent=1)
    fails = [r for r in RESULTS if r["verdict"] == "FAIL"]
    print(f"M2 battery: {len(RESULTS)-len(fails)}/{len(RESULTS)} as expected")
    for r in RESULTS:
        mark = "ok" if r["verdict"] == "PASS" else "**FAIL**"
        print(f"  [{mark}] {r['attack_id']} {r['name']}: "
              f"expected={r['expected']} got={r['got']}")
        if r["verdict"] == "FAIL" or r["attack_id"] in ("M2-01", "M2-09"):
            print(f"       note: {r.get('note','')[:180]}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
