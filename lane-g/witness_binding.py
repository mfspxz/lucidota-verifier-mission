#!/usr/bin/env python3
"""LANE G — independent-witness binding PROTOTYPE (night shift, red team).

The gap between EXECUTION and RECEIPT: Amendment 5 (A5-4) verifies an
execution record against the RUNNER's own signature. The runner IS the
executor — so every execution record is SELF-ATTESTED. A runner-key
holder can mint execution records for runs that never happened and
_verify_exec_record ACCEPTs: between EXECUTION and RECEIPT there is no
independent observation. The executor witnesses its own execution.

This prototype applies the constitution ONE LEVEL DOWN: an execution
record promotes to WITNESSED only when an INDEPENDENT witness attests
the execution. Hard rules:

  (a) The witness channel is one the executor does not control.
      Witness attestations are HMAC-signed by keys from DESK_WITNESSES
      (local-policy provisioned, never caller-registered), and the
      witness's id AND key bytes must differ from the executor's —
      byte-level key comparison catches id-renamed collusion.
  (b) Witness evidence terminates at configured trust roots via an
      acyclic DAG evaluator modeled on the desk's A5-3 _dep_cycle
      (iterative DFS, forward references resolved live). Witness
      attestations are depth-0 at their provisioned root BY CONSTRUCTION
      (no delegation edges); any cycle -> UNKNOWN, never ESTABLISHED.
  (c) Unknown witness / cycle -> UNKNOWN or REJECT; never ESTABLISHED.

Prototyped ALONGSIDE the desk server: imports experiment-desk/server.py
for _verify_exec_record and the canonical forms. No existing server code
is modified; no new code paths are added to the server.

Verifier result vocabulary: ACCEPT (runner-verified AND independently
witnessed), REJECT (a named gate failed — the verifier said NO, INV4),
UNKNOWN (the verifier cannot determine: unknown witness channel or
cyclic attestation graph — never promoted, never ESTABLISHED).

All keys/nonces in tests are synthetic and disposable.
"""
import hashlib
import hmac
import json
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.expanduser("~/workspace/mcp-servers/experiment-desk"))
import server as desk_server  # noqa: E402  (prototype alongside, not a fork)

WITNESS_V1 = "witness/v1"
WITNESS_RESERVED = {"v", "witness_id", "exec_sha", "subject_id", "exp_id",
                    "issued_at", "not_after", "nonce", "wit_sig"}
# A witness attestation must be issued within this window of verify time.
WITNESS_FRESHNESS_WINDOW_S = 3600
WITNESS_CLOCK_SKEW_S = 300
_DEP_KEYS = desk_server._DEP_REF_KEYS
_HASH_RE = desk_server.HASH_RE
_TS_FMT = "%Y-%m-%dT%H:%M:%SZ"


class WitnessError(Exception):
    pass


def _canonical(obj):
    return desk_server.canonical(obj)


def _now():
    return datetime.now(timezone.utc)


def _fmt(dt):
    return dt.strftime(_TS_FMT)


def _parse_ts(value):
    try:
        return datetime.strptime(value, _TS_FMT).replace(tzinfo=timezone.utc)
    except Exception:
        return None


def _witness_body(doc):
    """Flat attested claims, top level, covered by the signature —
    same convention as the desk's warrant/exec bodies."""
    body = {k: doc[k] for k in
            ("v", "witness_id", "exec_sha", "subject_id", "exp_id",
             "issued_at", "not_after", "nonce")}
    for k, v in doc.items():
        if k not in WITNESS_RESERVED:
            body[k] = v
    return body


def _witness_sig(doc, witness_key):
    return hmac.new(witness_key, _canonical(_witness_body(doc)),
                    hashlib.sha256).hexdigest()


def mint_witness_attestation(witness_key, witness_id, exec_bytes,
                             subject_id, exp_id, nonce, issued_at=None,
                             not_after=None, extra=None):
    """POLICY-SIDE helper: mint a witness attestation. The red-team
    battery plays the policy authority for honest witnesses and plays
    the attacker for everything else."""
    now = _now()
    doc = {
        "v": WITNESS_V1,
        "witness_id": witness_id,
        "exec_sha": desk_server.sha256_hex(exec_bytes),
        "subject_id": subject_id,
        "exp_id": exp_id,
        "issued_at": issued_at or _fmt(now),
        "not_after": not_after or _fmt(now + timedelta(hours=1)),
        "nonce": nonce,
    }
    if extra:
        doc.update(extra)
    doc["wit_sig"] = _witness_sig(doc, witness_key)
    return json.dumps(doc, sort_keys=True).encode()


def _dep_edges_of_witness(doc_bytes, self_sha=None):
    """Caller-authored dependency edges inside a witness attestation.
    Only 64-hex values count as edges (desk A5-3 semantics: names don't
    create edges; non-resolving values are ignored here — resolution is
    against the live attestation registry at verify time). Self-
    references are excluded (desk parity: a self-edge is not a
    dependency)."""
    try:
        doc = json.loads(doc_bytes)
    except Exception:
        return []
    if not isinstance(doc, dict):
        return []
    refs = []
    for k in _DEP_KEYS:
        v = doc.get(k)
        if isinstance(v, str) and _HASH_RE.fullmatch(v) and v not in refs:
            if self_sha is not None and v == self_sha:
                continue
            refs.append(v)
    return refs


class WitnessBinder:
    """Independent-witness binding over desk-verified execution records."""

    def __init__(self, desk, witness_roots, runner_roots,
                 journal_path=None, min_witnesses=1):
        """
        desk: a Desk instance (for the A5-4 _verify_exec_record baseline).
        witness_roots: {witness_id: key_bytes} — DESK_WITNESSES,
          provisioned by local policy, never caller-registered.
        runner_roots: {runner_id: key_bytes} — DESK_RUNNERS, needed for
          the independence check (the executor must not hold the
          witness channel).
        journal_path: file for the witness replay/equivocation journal
          (persisted; survives restarts — a memory-only journal would
          let replays through after restart). REQUIRED: passing None,
          any empty/blank path, or any non-string falsy value (0,
          False) raises WitnessError (fail closed).
          A missing or memory-only journal is never silently accepted —
          R2 red team proved the default construction let restart
          replays and cross-restart equivocation through (E1a/E1b).
        min_witnesses: quorum — how many DISTINCT independent witnesses
          must attest before promotion (default 1, preserving legacy
          behavior). Pinned-witness-key compromise is
          signature-undetectable, and neither freshness windows, nonce
          single-use, nor the equivocation log binds the KEY HOLDER
          (KB-01/KB-02/KB-06): they bind attestations, not keys. Quorum
          is the only in-module tightening that raises the bar — a
          single compromised witness key is insufficient when
          min_witnesses > 1. Distinctness is by witness_id; each
          attestation still passes the full per-attestation gate chain
          (including W-SELF independence). A quorum failure burns no
          nonces (anti-griefing, W-10 parity). k compromised keys still
          defeat a k-quorum: see witness-key-compromise.md for the
          residual and why out-of-band rotation is the real remediation.
        """
        if isinstance(journal_path, os.PathLike):
            journal_path = os.fspath(journal_path)
        if (not isinstance(journal_path, str)
                or not journal_path.strip()):
            raise WitnessError(
                "journal_path is required and must be a non-empty path — "
                "a missing, empty, or blank journal path would silently "
                "degrade to a memory-only witness journal, which does not "
                "fail closed (restart replay + cross-restart equivocation "
                "would ACCEPT). Refusing to construct.")
        self.desk = desk
        self.witness_roots = dict(witness_roots)
        self.runner_roots = dict(runner_roots)
        self.journal_path = journal_path
        if (not isinstance(min_witnesses, int) or min_witnesses < 1):
            raise WitnessError("min_witnesses must be a positive integer — "
                               "a zero/negative quorum would silently "
                               "degrade witness binding")
        self.min_witnesses = min_witnesses
        self._witness_nonces = set()
        self._equivocation_log = {}   # (witness_id, exp_id, subject_id) -> exec_sha
        self._att_registry = {}       # witness_sha -> {"doc", "bytes"}
        if journal_path:
            self._load_journal()

    # ---- journal (persisted replay + equivocation state) ----
    def _load_journal(self):
        if not os.path.exists(self.journal_path):
            return
        with open(self.journal_path) as f:
            try:
                state = json.load(f)
            except Exception:
                raise WitnessError("witness journal is unparseable — "
                                   "fail closed")
        if not isinstance(state, dict):
            raise WitnessError("witness journal is corrupt — fail closed")
        self._witness_nonces = set(state.get("nonces", []))
        self._equivocation_log = {
            tuple(k.split("\x00")): v
            for k, v in state.get("equivocation_log", {}).items()}
        self._att_registry = state.get("registry", {})

    def _save_journal(self):
        if not self.journal_path:
            return
        state = {
            "nonces": sorted(self._witness_nonces),
            "equivocation_log": {
                "\x00".join(k): v for k, v in self._equivocation_log.items()},
            "registry": self._att_registry,
        }
        tmp = self.journal_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(state, f)
        os.replace(tmp, self.journal_path)

    # ---- attestation DAG evaluator (A5-3 model, over the witness registry)
    def _att_edges_live(self, witness_sha):
        """Edges of one witness attestation, resolved live against the
        registry: caller-authored dep edges (forward references close
        into cycles only once the target is registered) plus the
        verifier-added binding edge witness -> exec_sha."""
        rec = self._att_registry.get(witness_sha)
        if not rec:
            return []
        rec_bytes = bytes.fromhex(rec["bytes_hex"])
        edges = []
        for target in _dep_edges_of_witness(rec_bytes, self_sha=witness_sha):
            if target in self._att_registry and target not in edges:
                edges.append(target)
        # Binding edge: the attestation backs the execution it witnesses.
        # Exec records are sinks (no outgoing edges) — binding alone can
        # never close a cycle.
        exec_sha = rec["doc"].get("exec_sha")
        if isinstance(exec_sha, str) and _HASH_RE.fullmatch(exec_sha):
            edges.append("exec:" + exec_sha)
        return edges

    def _att_cycle(self, start_sha):
        """Iterative DFS over the attestation graph (dependent ->
        referenced), same algorithm as the desk's _dep_cycle. Returns
        the cycle path or None."""
        WHITE, GRAY, BLACK = 0, 1, 2
        color = {}
        stack = [(start_sha, iter(self._att_edges_live(start_sha)))]
        path = [start_sha]
        color[start_sha] = GRAY
        while stack:
            node, it = stack[-1]
            advanced = False
            for nxt in it:
                if nxt.startswith("exec:"):
                    continue  # sinks, never part of a cycle
                c = color.get(nxt, WHITE)
                if c == GRAY:
                    return path[path.index(nxt):] + [nxt]
                if c == WHITE:
                    color[nxt] = GRAY
                    stack.append((nxt, iter(self._att_edges_live(nxt))))
                    path.append(nxt)
                    advanced = True
                    break
            if not advanced:
                color[node] = BLACK
                stack.pop()
                path.pop()
        return None

    # ---- the witness gate ----
    def _reject(self, exp_id, failed_check, reason, checks):
        r = desk_server.receipt(
            "witness.verify", exp_id, "REJECT",
            checks + [desk_server.check(failed_check, False, reason)],
            extra={"evidence_kind": "ASSERTION",
                   "witnessed": False,
                   "witness_note": ("The executor cannot witness its own "
                                    "execution. Runner-verified records are "
                                    "assertions until independently "
                                    "witnessed.")})
        return {"verdict": "REJECT", "failed_check": failed_check,
                "reason": reason, "evidence_kind": "ASSERTION",
                "receipt": r}

    def _unknown(self, exp_id, failed_check, reason, checks):
        r = desk_server.receipt(
            "witness.verify", exp_id, "UNKNOWN",
            checks + [desk_server.check(failed_check, False, reason)],
            extra={"evidence_kind": "UNKNOWN",
                   "witnessed": False,
                   "witness_note": ("UNKNOWN is not ESTABLISHED. The "
                                    "verifier could not determine the "
                                    "witness channel; the record is not "
                                    "promoted.")})
        return {"verdict": "UNKNOWN", "failed_check": failed_check,
                "reason": reason, "evidence_kind": "UNKNOWN",
                "receipt": r}

    def verify(self, exec_bytes, witness_attestations, subject_id, exp_id,
               now=None):
        """Full witness gate. exec_bytes: the A5-4 execution record.
        witness_attestations: list of witness/v1 byte strings.
        Returns a verdict dict (ACCEPT/REJECT/UNKNOWN) with a receipt."""
        now = now or _now()
        exec_sha = desk_server.sha256_hex(exec_bytes)
        checks = []

        # Gate 0 — the A5-4 baseline still holds. A forged execution
        # record never reaches the witness layer.
        ok, reason, edoc = self.desk._verify_exec_record(exec_bytes)
        checks.append(desk_server.check(
            "exec_record runner-verified (A5-4 baseline)", ok,
            reason if not ok else "runner signature valid"))
        if not ok:
            return self._reject(exp_id, "W-BASELINE", reason, checks)
        runner_id = edoc["runner_id"]
        runner_key = self.runner_roots.get(runner_id)

        # Gate M — missing witness: the record does not promote.
        if not witness_attestations:
            return self._reject(
                exp_id, "W-MISSING",
                "W-MISSING: execution record is runner-verified but "
                "UNWITNESSED — the executor cannot witness its own "
                "execution. No promotion to WITNESSED.",
                checks)

        # Parse + register every submitted attestation first, so the DAG
        # check sees the full submitted graph (forward references included).
        parsed = []
        for i, wb in enumerate(witness_attestations):
            try:
                doc = json.loads(wb)
            except Exception:
                return self._reject(
                    exp_id, "W-PARSE",
                    f"W-PARSE: witness attestation #{i} does not parse "
                    "as JSON", checks)
            if not isinstance(doc, dict) or doc.get("v") != WITNESS_V1:
                return self._reject(
                    exp_id, "W-PARSE",
                    f"W-PARSE: witness attestation #{i} is not a "
                    "witness/v1 document", checks)
            wsha = desk_server.sha256_hex(wb if isinstance(wb, bytes)
                                          else wb.encode())
            # Registry stores hex (JSON-serializable for the journal).
            wb_hex = (wb.hex() if isinstance(wb, bytes)
                      else wb.encode().hex())
            self._att_registry[wsha] = {"doc": doc, "bytes_hex": wb_hex}
            parsed.append((wsha, doc))

        # Gate C — attestation DAG: cycles -> UNKNOWN, never ESTABLISHED.
        for wsha, _doc in parsed:
            cycle = self._att_cycle(wsha)
            if cycle:
                short = [s[:12] for s in cycle]
                checks.append(desk_server.check("attestation DAG acyclic",
                                                False, "cycle: " +
                                                " -> ".join(short)))
                return self._unknown(
                    exp_id, "W-CYCLE",
                    "W-CYCLE/INV4: mutual-witness cycle detected among "
                    f"attestations {' -> '.join(short)} — the attestation "
                    "graph cannot be ordered. Cycles never promote to "
                    "ESTABLISHED.", checks)
        checks.append(desk_server.check("attestation DAG acyclic", True,
                                        "no cycle from submitted witnesses"))

        # Gate T — trust-root termination: witness attestations are
        # depth-0 at their provisioned root BY CONSTRUCTION (like minted
        # warrants, the witness path accepts no dependency edges).
        # Caller-authored dep edges never terminate at a trust root.
        for wsha, doc in parsed:
            edges = _dep_edges_of_witness(
                bytes.fromhex(self._att_registry[wsha]["bytes_hex"]),
                self_sha=wsha)
            if edges:
                checks.append(desk_server.check(
                    "witness evidence trust-root-terminated", False,
                    f"delegation edges { [e[:12] for e in edges] }"))
                return self._reject(
                    exp_id, "W-ROOT",
                    "W-ROOT: witness attestation carries dependency edges "
                    "— witness evidence must terminate at a provisioned "
                    "trust root; witnessed-by-witness delegation is not a "
                    "trust root.", checks)
        checks.append(desk_server.check(
            "witness evidence trust-root-terminated", True,
            "depth-0 at provisioned witness root by construction"))

        # Per-attestation gates, fixed order, fail closed at first failure.
        # Nonces are tracked in-call (seen_this_call) as well as in the
        # persisted journal: a duplicate attestation inside one call is a
        # replay, but a failed call burns nobody's nonce (a failed attempt
        # must not grief a legitimate witness).
        seen_this_call = set()
        for wsha, doc in parsed:
            wid = doc.get("witness_id")

            # Binding: the witness must attest THIS execution, THIS
            # subject, THIS experiment.
            if (doc.get("exec_sha") != exec_sha
                    or doc.get("subject_id") != subject_id
                    or doc.get("exp_id") != exp_id):
                return self._reject(
                    exp_id, "W-BIND",
                    "W-BIND: witness attestation binds a different "
                    "execution/subject/experiment — a witness for the "
                    "wrong subject is not a witness for this one.",
                    checks)
            checks.append(desk_server.check("witness subject binding", True,
                                            f"{wid} -> this execution"))

            # Registration: unknown witness -> UNKNOWN. With no pinned
            # key there is nothing to verify against — the verifier can
            # neither accept nor reject the signature, so it determines
            # nothing. Never ESTABLISHED.
            wkey = self.witness_roots.get(wid)
            if wkey is None:
                return self._unknown(
                    exp_id, "W-UNKNOWN",
                    f"W-UNKNOWN: witness {wid!r} is not a provisioned "
                    "trust root — the verifier cannot consult an "
                    "unprovisioned witness channel. Never ESTABLISHED.",
                    checks)
            checks.append(desk_server.check("witness registered", True,
                                            f"{wid} pinned"))

            # Signature: forged attestation -> REJECT (INV1).
            expect = _witness_sig(doc, wkey)
            if not hmac.compare_digest(expect, str(doc.get("wit_sig") or "")):
                return self._reject(
                    exp_id, "W-FORGE",
                    "W-FORGE/INV1: witness signature INVALID against the "
                    "pinned witness trust root — forged attestation. "
                    "Names don't create provenance.", checks)
            checks.append(desk_server.check("witness signature valid", True,
                                            f"{wid} HMAC verified"))

            # Independence: the executor cannot witness its own
            # execution — by id AND by key bytes (catches same key under
            # a renamed witness id).
            if wid == runner_id or (runner_key is not None
                                    and hmac.compare_digest(wkey, runner_key)):
                return self._reject(
                    exp_id, "W-SELF",
                    "W-SELF: the executor cannot witness its own "
                    "execution — witness channel is not independent of "
                    f"runner {runner_id!r} (id or key material matches).",
                    checks)
            checks.append(desk_server.check("witness independent of executor",
                                            True,
                                            f"{wid} != runner {runner_id}"))

            # Freshness: stale attestations never witness.
            na = _parse_ts(doc.get("not_after") or "")
            ia = _parse_ts(doc.get("issued_at") or "")
            if na is None or na <= now:
                return self._reject(
                    exp_id, "W-STALE",
                    "W-STALE: witness attestation expired (not_after) — "
                    "stale witnesses never attest.", checks)
            if (ia is None or ia > now + timedelta(seconds=WITNESS_CLOCK_SKEW_S)
                    or ia < now - timedelta(seconds=WITNESS_FRESHNESS_WINDOW_S)):
                return self._reject(
                    exp_id, "W-STALE",
                    "W-STALE: witness attestation not fresh (issued_at "
                    "outside the freshness window) — a stale witness "
                    "cannot attest a fresh execution.", checks)
            checks.append(desk_server.check("witness fresh", True,
                                            "not_after in future, issued "
                                            "within window"))

            # Replay: witness nonces are single-use (persisted journal).
            # seen_this_call catches a duplicate attestation inside one
            # call without burning nonces on a failed call.
            nonce = doc.get("nonce")
            if (not nonce or nonce in self._witness_nonces
                    or nonce in seen_this_call):
                return self._reject(
                    exp_id, "W-REPLAY",
                    "W-REPLAY: witness nonce already consumed — replay "
                    "REJECTed (persisted replay journal).", checks)
            checks.append(desk_server.check("witness nonce fresh", True,
                                            "nonce not previously consumed"))
            seen_this_call.add(nonce)

            # Equivocation: one witness, one execution per
            # (witness, experiment, subject). A second, conflicting
            # attestation is a lying witness — or a compromised key.
            ekey = (wid, exp_id, subject_id)
            prior = self._equivocation_log.get(ekey)
            if prior is not None and prior != exec_sha:
                return self._reject(
                    exp_id, "W-EQUIVOCATE",
                    "W-EQUIVOCATE: witness already attested a DIFFERENT "
                    "execution for this experiment/subject — an "
                    "equivocating witness attests nothing.", checks)
            checks.append(desk_server.check("witness not equivocating", True,
                                            "no conflicting attestation"))

        # Quorum (W-QUORUM): k distinct independent witnesses required.
        # Pinned-key compromise is signature-undetectable, and the
        # per-attestation gates (freshness, nonce, equivocation) bind
        # attestations, not the key holder (KB-01/KB-02/KB-06). Quorum is
        # evaluated AFTER every attestation passed the full gate chain —
        # each witness here is registered, signature-valid, independent
        # of the executor, fresh, un-replayed, and non-equivocating.
        # Distinctness is by witness_id (ids are policy-provisioned, not
        # caller-declared; W-SELF already compared key bytes against the
        # runner's). A quorum failure consumes no nonces and writes no
        # equivocation entries — a failed attempt must not grief
        # legitimate witnesses (W-10 parity).
        distinct = {doc["witness_id"] for _s, doc in parsed}
        if len(distinct) < self.min_witnesses:
            checks.append(desk_server.check(
                "witness quorum met", False,
                f"{len(distinct)} distinct witness(es), policy requires "
                f"{self.min_witnesses}"))
            return self._reject(
                exp_id, "W-QUORUM",
                "W-QUORUM: only "
                f"{len(distinct)} distinct independent witness(es) "
                f"attested; policy requires {self.min_witnesses} — a "
                "single witness key is not sufficient.", checks)
        checks.append(desk_server.check("witness quorum met", True,
                                        f"{len(distinct)} distinct "
                                        f"witness(es), requires "
                                        f"{self.min_witnesses}"))

        # All gates passed: consume nonces, record the log, persist.
        self._witness_nonces.update(seen_this_call)
        for _wsha, doc in parsed:
            self._equivocation_log[(doc["witness_id"], exp_id,
                                    subject_id)] = exec_sha
        self._save_journal()
        checks.append(desk_server.check("witness gate complete", True,
                                        "runner-verified AND independently "
                                        "witnessed"))
        r = desk_server.receipt(
            "witness.verify", exp_id, "ACCEPT", checks,
            extra={"evidence_kind": "WITNESSED_EXECUTION",
                   "witnessed": True,
                   "runner_id": runner_id,
                   "witnesses": [d["witness_id"] for _s, d in parsed]})
        return {"verdict": "ACCEPT", "failed_check": None,
                "reason": "execution runner-verified and independently "
                          "witnessed",
                "evidence_kind": "WITNESSED_EXECUTION", "receipt": r}


def load_witness_roots(raw):
    """DESK_WITNESSES env as JSON {witness_id: hexkey}. Provisioned by
    local policy; no caller registration path exists on purpose."""
    raw = (raw or "").strip()
    if not raw:
        return {}
    try:
        doc = json.loads(raw)
    except Exception:
        raise WitnessError("DESK_WITNESSES is not valid JSON")
    if not isinstance(doc, dict):
        raise WitnessError("DESK_WITNESSES must be a JSON object")
    out = {}
    for wid, kh in doc.items():
        try:
            out[str(wid)] = bytes.fromhex(str(kh).strip())
        except ValueError:
            raise WitnessError(
                f"DESK_WITNESSES: key for witness {wid!r} is not valid hex")
    return out
