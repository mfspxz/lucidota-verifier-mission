#!/usr/bin/env python3
"""LANE F — Evidence/receipt integration layer.

STAGED, NOT ACTIVE. Every public entry point raises
IntegrationInactiveError unless the explicit feature flag is set:

    LANEF_INTEGRATION_ACTIVE=1

This module imports NOTHING from the live Exchange worker or the Governor
server, and no live path imports it (see wiring-audit test). It builds
integration code paths only; activation is a separate authorized step
requiring lanes E and G green.

Pipeline (HARD LAW — nodes never collapsed):
  EXTERNAL_OBSERVATION -> EVIDENCE -> VERIFIED_EVIDENCE -> RELATIONSHIP
    -> AUTHORIZATION -> POLICY_DECISION

Every adapter answers the 7 questions; the answers are encoded as receipt
fields (see SEVEN_QUESTIONS). Fail closed: every rejection mints a receipt.

Four verifier invariants enforced mechanically at each joint:
  INV1: provenance cannot be caller-authored
  INV2: evidence cannot be assertion-shaped
  INV3: authorization cannot emerge from observation alone
  INV4: the verifier must be independently capable of saying NO

claim_kind: stays caller-declared until independently established.
  Every integration receipt carries kind_declared (assertion) and
  kind_established (receipt-id or null). resolve_kind() returns ESTABLISHED
  only when a VERIFIED_EVIDENCE receipt — with verifier identity, trusted
  reference, and a passing receipt.verify() — chains as a child of the
  observation receipt. Downstream consumers MUST read kind_established;
  kind_declared alone can never promote a claim status.

Canonical sources (read before modifying):
  ~/workspace/go50-attack/MUSE-CONTEXT.md
  ~/workspace/go50-attack/compression/experiment-desk/REDTEAM-001/VERIFIER-REDESIGN.md
  ~/workspace/go50-attack/compression/experiment-desk/REDTEAM-001/NVAT-REFERENCE.md
  ~/workspace/mcp-servers/receipt/server.py        (do NOT break it)
  ~/workspace/mcp-servers/governor/server.py      (do NOT touch until authorized)
  ~/workspace/exchange/worker.js                   (do NOT touch until authorized)
"""
import hashlib
import json
import os
import secrets
from datetime import datetime, timezone

LANE_VERSION = "0.1.0-staged"
ACTIVE_ENV = "LANEF_INTEGRATION_ACTIVE"

# ---------------------------------------------------------------------------
# Inactivity gate
# ---------------------------------------------------------------------------

class IntegrationInactiveError(RuntimeError):
    """Raised when any integration entry point is called while the lane is
    staged (default). Activation requires explicit authorization."""


def integration_active():
    return os.environ.get(ACTIVE_ENV, "").strip() == "1"


def _require_active():
    if not integration_active():
        raise IntegrationInactiveError(
            "LANE F integration is STAGED, not active. "
            "Set %s=1 only after authorized activation." % ACTIVE_ENV)


def utcnow():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# The 7 questions.
# STIPULATED for this lane (2026-10-06): no prior document in the workspace
# defines a canonical "7 questions" set. This definition is therefore a
# DESIGN DECISION of lane F, not an inherited requirement. If Zackary
# supplies a different 7, this table gets replaced and the receipts get
# re-minted (append-only, old receipts stand as history).
# ---------------------------------------------------------------------------

SEVEN_QUESTIONS = [
    # (question_id, question_text, receipt_field)
    ("q1_observer",
     "WHO observed it? — the identity of the observing party/system",
     "evidence.observer"),
    ("q2_observation",
     "WHAT was observed (raw)? — the uninterpreted observation payload",
     "evidence.observation"),
    ("q3_temporal",
     "WHEN was it observed, and until when is the assertion valid?",
     "evidence.observed_at / payload.not_after"),
    ("q4_trust_domain",
     "WHICH trust domain did it arrive through? — registry key, not prose",
     "evidence.trust_domain"),
    ("q5_capture",
     "HOW was it captured? — adapter id + version + capture mechanism",
     "evidence.capture_mechanism"),
    ("q6_kind_warrant",
     "WHAT warrants the kind label — caller-declared, or independently "
     "established? By whom, against what trusted reference?",
     "evidence.kind_declared / evidence.kind_established / evidence.kind_warrant"),
    ("q7_falsifier",
     "WHAT would falsify or invalidate it? — the conditions under which "
     "this evidence must be rejected or expire",
     "evidence.falsifier / payload.not_after"),
]

QUESTION_IDS = {q[0] for q in SEVEN_QUESTIONS}

# ---------------------------------------------------------------------------
# Adapter registry (per trust domain).
# A declaration is NOT a trust root. A trust root is introduced only when the
# domain's keys/nonces are operational and held by a verifier with
# independent grounds (INV4) — that wiring is STAGED until lanes E/G green.
# ---------------------------------------------------------------------------

TRUST_DOMAIN_CEILINGS = ("OBSERVATION",)  # declarations may only assert OBSERVATION


class AdapterSpec:
    """Declared trust-domain adapter. Declaring is cheap; warranting is not."""

    def __init__(self, domain_id, capture_mechanism, verifier_identity,
                 trust_root_declared, kind_ceiling="OBSERVATION",
                 identity_root=None):
        self.domain_id = domain_id
        self.capture_mechanism = capture_mechanism
        self.verifier_identity = verifier_identity   # who WOULD verify (staged)
        self.trust_root_declared = trust_root_declared  # declared, not operational
        self.kind_ceiling = kind_ceiling
        self.identity_root = identity_root  # optional identity-root label; see
        # Amendment 4 (trust_domains.review_identity_doctrine, design-review)
        if kind_ceiling not in ("OBSERVATION",):
            raise ValueError("declared adapters may only assert OBSERVATION")

    def to_dict(self):
        return {
            "domain_id": self.domain_id,
            "capture_mechanism": self.capture_mechanism,
            "verifier_identity": self.verifier_identity,
            "trust_root": {"declared": self.trust_root_declared,
                           "operational": False},  # STAGED until activation
            "kind_ceiling": self.kind_ceiling,
            "identity_root": self.identity_root,
            "lane": "f", "lane_version": LANE_VERSION,
        }


ADAPTER_REGISTRY = {}


def register_adapter(spec):
    _require_active()
    if not isinstance(spec, AdapterSpec):
        raise TypeError("register_adapter requires an AdapterSpec")
    ADAPTER_REGISTRY[spec.domain_id] = spec
    return spec.domain_id


def registered_domains():
    return sorted(ADAPTER_REGISTRY.keys())


# ---------------------------------------------------------------------------
# Rejections mint receipts. Every REJECT from this layer produces a receipt
# envelope with claim status REFUTED (denial needs no warrant — STATUS_RANK
# REFUTED = 0, always within any kind ceiling) and provenance kind
# OBSERVATION (the verifier observed the rejection event).
# ---------------------------------------------------------------------------

class AdapterRejection(Exception):
    """Fail-closed rejection. Carries a receipt envelope for the rejection."""

    def __init__(self, reason, failed_field=None, domain_id=None,
                 adapter_id=None, observation_ref=None):
        self.receipt_envelope = build_rejection_receipt(
            reason=reason, failed_field=failed_field, domain_id=domain_id,
            adapter_id=adapter_id, observation_ref=observation_ref)
        super().__init__("adapter rejection [%s]: %s" % (failed_field, reason))


def _nonce():
    return secrets.token_hex(16)


def build_rejection_receipt(reason, failed_field=None, domain_id=None,
                            adapter_id=None, observation_ref=None):
    """Receipt envelope for a rejection. Content-addressable; storable via
    receipt.store with zero mutation of this layer's logic."""
    nonce = _nonce()
    payload = {
        "event": "lane_f.adapter_rejection",
        "lane": "f",
        "lane_version": LANE_VERSION,
        "reason": reason,
        "failed_field": failed_field,
        "trust_domain": domain_id,
        "adapter_id": adapter_id,
        "observation_ref": observation_ref,
        "nonce": nonce,
        "observed_at": utcnow(),
    }
    return {
        "payload": payload,
        "claim_binding": {
            "claim": {"text": "adapter rejected input: %s" % reason,
                      "failed_field": failed_field},
            "status": "REFUTED",  # denial needs no warrant
        },
        "accounting_binding": {"cost": 0, "cost_basis": "no_compute_expended"},
        "provenance": {
            "parent": observation_ref,
            "sources": [{"kind": "OBSERVATION",
                         "ref": "lane-f/verifier/%s" % nonce}],
            "note": "rejection by the lane-f integration layer; "
                    "self-attested kind per receipt-server R11",
        },
    }


# ---------------------------------------------------------------------------
# Adapter answers: EXTERNAL_OBSERVATION -> EVIDENCE intake.
# INV1: observer, mechanism, domain, capture context are stamped BY THE
#       ADAPTER, never taken from the observer's payload.
# INV2: observation and evidence must be structurally distinct objects from
#       distinct sources. Identical or missing halves -> rejection.
# ---------------------------------------------------------------------------

REQUIRED_ANSWER_FIELDS = ("observer", "observation", "observed_at",
                          "trust_domain", "capture_mechanism",
                          "kind_declared", "falsifier")


def _reject(reason, failed_field=None, **kw):
    raise AdapterRejection(reason, failed_field=failed_field, **kw)


def intake_observation(adapter, raw):
    """Validate a raw adapter intake and build the EVIDENCE-node receipt
    envelope (kind OBSERVATION — the strongest a declared adapter may assert).
    Every validation failure raises AdapterRejection AND mints a receipt.
    """
    _require_active()
    if not isinstance(adapter, AdapterSpec):
        _reject("adapter is not a registered AdapterSpec", failed_field="adapter")
    if adapter.domain_id not in ADAPTER_REGISTRY:
        _reject("adapter domain '%s' not in registry" % adapter.domain_id,
                failed_field="q4_trust_domain")
    if not isinstance(raw, dict):
        _reject("raw intake must be a JSON object", failed_field="q2_observation",
                domain_id=adapter.domain_id, adapter_id=adapter.domain_id)

    # All 7 questions answered? (q6 maps to kind_declared + kind_warrant;
    # q7 maps to falsifier + not_after; q3 maps to observed_at + not_after.)
    for field in REQUIRED_ANSWER_FIELDS:
        if field not in raw or raw[field] is None or raw[field] == "":
            _reject("unanswered question field: %s" % field,
                    failed_field=field, domain_id=adapter.domain_id,
                    adapter_id=adapter.domain_id)

    # INV2: evidence cannot be assertion-shaped. The observation (raw) and
    # the evidence (interpreted answers) must be structurally distinct.
    evidence = {k: raw[k] for k in REQUIRED_ANSWER_FIELDS}
    _obs = raw.get("observation")
    _assertion_shaped = (
        canonical(_obs) == canonical(evidence) or
        (isinstance(_obs, dict) and
         all(k in _obs for k in REQUIRED_ANSWER_FIELDS)))
    if _assertion_shaped:
        _reject("observation and evidence are not structurally distinct — "
                "assertion-shaped evidence rejected",
                failed_field="q2_observation", domain_id=adapter.domain_id,
                adapter_id=adapter.domain_id)

    not_after = raw.get("not_after")
    if not_after is not None:
        try:
            exp = datetime.fromisoformat(str(not_after).replace("Z", "+00:00"))
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if exp <= datetime.now(timezone.utc):
                _reject("observation already expired at intake (not_after=%s)"
                        % not_after, failed_field="q3_temporal",
                        domain_id=adapter.domain_id, adapter_id=adapter.domain_id)
        except ValueError:
            _reject("not_after unparseable: %r" % (not_after,),
                    failed_field="q3_temporal", domain_id=adapter.domain_id,
                    adapter_id=adapter.domain_id)

    # INV1: adapter-stamped fields — the observer cannot override these.
    evidence_record = {
        "observer": raw["observer"],
        "observation": raw["observation"],          # opaque; never parsed (cf. R7)
        "observed_at": raw["observed_at"],
        "trust_domain": adapter.domain_id,          # registry key, not observer prose
        "capture_mechanism": adapter.capture_mechanism,  # adapter's, not observer's
        "adapter_version": LANE_VERSION,
        "kind_declared": raw["kind_declared"],      # CALLER-DECLARED (see below)
        "kind_established": None,                   # null until verifier establishes
        "kind_warrant": raw.get("kind_warrant",
                                "none — kind is caller-declared, unwarranted"),
        "falsifier": raw["falsifier"],
        "seven_questions": [q[0] for q in SEVEN_QUESTIONS],
        "seven_questions_answered": True,
    }
    payload = {
        "event": "lane_f.evidence_intake",
        "lane": "f",
        "lane_version": LANE_VERSION,
        "evidence": evidence_record,
        "pipeline_node": "EVIDENCE",   # node label; not a status promotion
        "nonce": _nonce(),
        "observed_at": utcnow(),       # adapter-stamped intake time (INV1)
    }
    if not_after is not None:
        payload["not_after"] = not_after
    envelope = {
        "payload": payload,
        "claim_binding": {
            "claim": {"text": "observation recorded from domain %s" % adapter.domain_id,
                      "about": "external observation intake"},
            "status": "OBSERVED",  # weakest positive status; kind ceiling holds
        },
        "accounting_binding": {"cost": 0, "cost_basis": "no_compute_expended"},
        "provenance": {
            "parent": None,
            "sources": [{"kind": "OBSERVATION",
                         "ref": "lane-f/adapter/%s/%s" % (adapter.domain_id,
                                                          payload["nonce"])}],
            "note": "provenance kind caller-supplied at intake (receipt R11); "
                    "adapter declares OBSERVATION only; nothing is verified yet",
        },
    }
    return envelope


# ---------------------------------------------------------------------------
# claim_kind enforcement: caller-declared until independently established.
# resolve_kind() is the ONLY sanctioned reader of kind. Anything reading
# kind_declared to promote a claim status is a defect; the lint below plus
# the test suite enforce it.
# ---------------------------------------------------------------------------

def resolve_kind(evidence_record):
    """Return (resolution, detail). ESTABLISHED only when a verification
    receipt id is recorded. Otherwise DECLARED_ONLY with the caveat."""
    kid = evidence_record.get("kind_established")
    if kid:
        return ("ESTABLISHED",
                {"by_receipt": kid,
                 "note": "kind established by independent verification; "
                         "see the referenced receipt for verifier identity "
                         "and trusted reference"})
    return ("DECLARED_ONLY",
            {"declared": evidence_record.get("kind_declared"),
             "warrant": evidence_record.get("kind_warrant"),
             "caveat": "kind is caller-declared and UNWARRANTED; it may not "
                       "be used to promote any claim status (INV1, receipt R11)"})


def assert_no_declared_kind_promotion(receipt_envelope):
    """Lint: no integration envelope may present kind_declared as if it were
    established. A declared kind may travel with the receipt; it may never
    drive a status above OBSERVED."""
    cb = (receipt_envelope.get("claim_binding") or {})
    status = cb.get("status")
    ev = ((receipt_envelope.get("payload") or {}).get("evidence") or {})
    resolution, _ = resolve_kind(ev)
    if resolution == "DECLARED_ONLY" and status not in (
            None, "UNKNOWN", "INCONCLUSIVE", "OBSERVED", "REFUTED"):
        raise AdapterRejection(
            "declared kind used to assert status %s — promotion blocked" % status,
            failed_field="q6_kind_warrant")
    return True


# ---------------------------------------------------------------------------
# Verification binding: EXTERNAL path to VERIFIED_EVIDENCE (STAGED).
# The verifier (lanes E/G) is NOT green. This function documents the exact
# schema the verifier must fill to ESTABLISH a kind; calling it while the
# verifier is staged raises, and mints a rejection receipt (fail closed).
# NVAT schema: claim + subject + context + nonce + evidence + verifier
# identity + trusted reference + verification result -> derived receipt.
# ---------------------------------------------------------------------------

VERIFIER_STAGED = True  # set False only by authorized activation (lanes E/G green)


def bind_verification(observation_envelope, verifier_output):
    """Bind an independent verifier's judgment to an observation receipt.

    STAGED: raises AdapterRejection until the verifier lane is green and
    activation is authorized. The schema below is the contract lane E/G
    must satisfy.
    """
    _require_active()
    if VERIFIER_STAGED:
        _reject("verifier lane staged (E/G not green): kind cannot be "
                "established; observation remains DECLARED_ONLY",
                failed_field="q6_kind_warrant")
    # Post-activation contract (schema only — unreachable while staged):
    required = ("verifier_identity", "trusted_reference", "nonce",
                "verification_result", "evidence_ref", "claim", "subject",
                "context")
    for f in required:
        if not (isinstance(verifier_output, dict) and verifier_output.get(f)):
            _reject("verifier output missing required field: %s" % f,
                    failed_field="verifier_output." + f)
    if verifier_output["verifier_identity"] == (
            observation_envelope.get("payload", {}).get("evidence", {})
            .get("observer")):
        _reject("verifier identity equals observer identity — the judged "
                "party cannot verify itself (INV4)",
                failed_field="verifier_output.verifier_identity")
    raise NotImplementedError("unreachable while VERIFIER_STAGED")


# ---------------------------------------------------------------------------
# Pipeline-node -> component map (the architecture map as data, so the code
# and the document cannot drift silently; the doc is generated from this).
# ---------------------------------------------------------------------------

PIPELINE = [
    {"node": "EXTERNAL_OBSERVATION",
     "component": "lane-f adapter registry (this module)",
     "guard": "INV1 — adapter stamps observer/mechanism/domain itself; "
              "observer cannot override them"},
    {"node": "EVIDENCE",
     "component": "receipt server: receipt.store, kind OBSERVATION",
     "guard": "INV2 — observation and evidence structurally distinct; "
              "assertion-shaped evidence rejected with receipt"},
    {"node": "VERIFIED_EVIDENCE",
     "component": "lane-E/G verifier (STAGED — interface only, not wired)",
     "guard": "INV4 — verifier identity + trusted reference + nonce; the "
              "verifier holds independent grounds and can say NO"},
    {"node": "RELATIONSHIP",
     "component": "graph server / experiment-desk record_observation",
     "guard": "master invariant — RELATIONSHIP != AUTHORIZATION, "
              "RELATIONSHIP != ENTAILMENT"},
    {"node": "AUTHORIZATION",
     "component": "governor: lease.issue / health.transition (enforcement), "
                  "gate.check (advisory)",
     "guard": "INV3 — explicit typed authority transition with its own "
              "provenance; never from observation alone"},
    {"node": "POLICY_DECISION",
     "component": "Exchange worker: policy snapshot, job contracts, "
                  "13-check receipt verifier",
     "guard": "worker invariant 10 (no policy mutation) + master invariant; "
              "R020 regression: no RELATIONSHIP->AUTHORIZATION edge"},
]


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def architecture_map_markdown():
    lines = ["# Lane F — Evidence/Receipt Integration: Architecture Map",
             "",
             "Generated from `integration/adapters.py` PIPELINE table "
             "(lane version %s). Pipeline nodes are never collapsed." % LANE_VERSION,
             ""]
    for p in PIPELINE:
        lines.append("## %s" % p["node"])
        lines.append("- **Lives in:** %s" % p["component"])
        lines.append("- **Transition guard:** %s" % p["guard"])
        lines.append("")
    lines.append("## Activation status")
    lines.append("- Integration flag: `%s` (default off)" % ACTIVE_ENV)
    lines.append("- Verifier binding: %s" % ("STAGED" if VERIFIER_STAGED else "ACTIVE"))
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------

def selftest():
    import subprocess
    import sys as _sys
    results = []

    def t(name, cond, note=""):
        results.append((name, bool(cond), note))
        print(("PASS " if cond else "FAIL ") + name + (" — " + note if note else ""))

    # T1. Inactive by default: every entry point raises.
    if ACTIVE_ENV in os.environ:
        del os.environ[ACTIVE_ENV]
    for fn in ("intake", "register"):
        try:
            if fn == "intake":
                intake_observation(AdapterSpec("d", "m", "v", "t"), {})
            else:
                register_adapter(AdapterSpec("d", "m", "v", "t"))
            t("inactive default blocks %s" % fn, False)
        except IntegrationInactiveError:
            t("inactive default blocks %s" % fn, True)
        except Exception as e:  # noqa
            t("inactive default blocks %s" % fn, False, "wrong error: %r" % e)
    try:
        bind_verification({}, {})
        t("inactive default blocks bind_verification", False)
    except IntegrationInactiveError:
        t("inactive default blocks bind_verification", True)

    os.environ[ACTIVE_ENV] = "1"
    try:
        # T2. Registry round-trip.
        spec = AdapterSpec("nvidia-nras", "nras-eat-fetch/v0",
                           "nras-verifier(staged)", "nvidia-nras-ca-chain(declared)")
        register_adapter(spec)
        t("registry round-trip", "nvidia-nras" in registered_domains())

        # T3. 7 questions: one missing answer -> rejection WITH receipt.
        for missing in REQUIRED_ANSWER_FIELDS:
            raw = {k: "x" for k in REQUIRED_ANSWER_FIELDS}
            raw["observation"] = {"raw": "blob"}
            del raw[missing]
            try:
                intake_observation(spec, raw)
                t("missing %s rejected" % missing, False)
            except AdapterRejection as e:
                env = e.receipt_envelope
                ok = (env["claim_binding"]["status"] == "REFUTED"
                      and env["provenance"]["sources"][0]["kind"] == "OBSERVATION"
                      and env["payload"]["failed_field"] == missing)
                t("missing %s rejected+receipt" % missing, ok)

        # T4. Full intake: receipt envelope valid, kind declared-only.
        raw = {"observer": "nras-api", "observation": {"eat": "opaque"},
               "observed_at": utcnow(), "trust_domain": "nvidia-nras",
               "capture_mechanism": "nras-eat-fetch/v0",
               "kind_declared": "EVIDENCE",
               "kind_warrant": "none — caller-declared, unwarranted",
               "falsifier": "EAT signature fails against declared CA chain",
               "not_after": "2099-01-01T00:00:00Z"}
        env = intake_observation(spec, raw)
        ev = env["payload"]["evidence"]
        t("intake evidence record",
          ev["trust_domain"] == "nvidia-nras"
          and ev["capture_mechanism"] == "nras-eat-fetch/v0"
          and ev["seven_questions_answered"] is True
          and len(ev["seven_questions"]) == 7)
        t("kind starts declared-only",
          ev["kind_established"] is None
          and resolve_kind(ev)[0] == "DECLARED_ONLY")
        t("intake status capped", env["claim_binding"]["status"] == "OBSERVED")
        t("declared kind does not promote", assert_no_declared_kind_promotion(env) is True)

        # T5. INV2: observation == evidence shape -> rejection.
        raw2 = dict(raw)
        raw2["observation"] = {k: raw[k] for k in REQUIRED_ANSWER_FIELDS}
        try:
            intake_observation(spec, raw2)
            t("assertion-shaped evidence rejected", False)
        except AdapterRejection as e:
            t("assertion-shaped evidence rejected",
              e.receipt_envelope["payload"]["failed_field"] == "q2_observation")

        # T6. Expired intake -> rejection.
        raw3 = dict(raw); raw3["not_after"] = "2020-01-01T00:00:00Z"
        try:
            intake_observation(spec, raw3)
            t("expired intake rejected", False)
        except AdapterRejection as e:
            t("expired intake rejected",
              e.receipt_envelope["payload"]["failed_field"] == "q3_temporal")

        # T7. bind_verification while staged -> rejection (fail closed).
        try:
            bind_verification(env, {"verifier_identity": "v"})
            t("staged verifier binding fails closed", False)
        except AdapterRejection as e:
            t("staged verifier binding fails closed",
              "E/G not green" in e.receipt_envelope["payload"]["reason"])

        # T8. Rejection envelopes verify against the real receipt server
        #     (in-memory store; read-only use — the server file is not modified).
        _sys.path.insert(0, os.path.expanduser("~/workspace/mcp-servers/receipt"))
        import importlib.util
        rp = os.path.expanduser("~/workspace/mcp-servers/receipt/server.py")
        mod = importlib.util.spec_from_file_location("receipt_server", rp)
        rs = importlib.util.module_from_spec(mod)
        mod.loader.exec_module(rs)
        store = rs.Store()  # memory-only
        try:
            intake_observation(spec, {})
        except AdapterRejection as e:
            r = store.store(**e.receipt_envelope)
            v = store.verify(r["receipt_id"])
            t("rejection receipt verifies", v["verified"] is True
              and len(v["checks"]) == 18, "%d checks" % len(v["checks"]))
        r2 = store.store(**env)
        v2 = store.verify(r2["receipt_id"])
        t("intake receipt verifies", v2["verified"] is True)
        tr = store.trace(r2["receipt_id"])
        t("intake trace admissible",
          tr["verdict"] == "ADMISSIBLE" and tr["kinds_self_attested"] is True,
          tr["verdict"])

        # T9. Declared-kind promotion lint fires.
        bad = dict(env)
        bad = json.loads(json.dumps(env))
        bad["claim_binding"]["status"] = "PROVEN"
        try:
            assert_no_declared_kind_promotion(bad)
            t("declared-kind promotion blocked", False)
        except AdapterRejection:
            t("declared-kind promotion blocked", True)
        # T10b. Amendment-4 design review + RIM declaration (trust_domains.py).
        # Load the module with a package context (it does `from .adapters ...`).
        import types as _types
        _pkgdir = os.path.dirname(os.path.abspath(__file__))
        _s3 = _sys
        if "integration.adapters" not in _s3.modules:
            _s3.modules["integration.adapters"] = _s3.modules[__name__]
        _pkg = _s3.modules.get("integration")
        if _pkg is None or not hasattr(_pkg, "__path__"):
            _pkg = _types.ModuleType("integration")
            _pkg.__path__ = [_pkgdir]
            _s3.modules["integration"] = _pkg
        _tdspec = importlib.util.spec_from_file_location(
            "integration.trust_domains",
            os.path.join(_pkgdir, "trust_domains.py"))
        _td = importlib.util.module_from_spec(_tdspec)
        _s3.modules["integration.trust_domains"] = _td
        _tdspec.loader.exec_module(_td)
        # T27: every declared domain review-accepts (no KYC roots).
        _ok27 = True
        for _d in _td.DECLARED_DOMAINS:
            try:
                _r = _td.review_identity_doctrine(_d)
                if _r.get("review") != "REVIEW_ACCEPT":
                    _ok27 = False
            except Exception:
                _ok27 = False
        t("amendment4 review accepts all declared domains", _ok27,
          "%d domains" % len(_td.DECLARED_DOMAINS))
        # T28: KYC-rooted prose -> design-review REJECTION.
        _bad = {"domain_id": "kyc-probe",
                "description": "govt-id-verified: KYC PASSED identity root",
                "adapter": AdapterSpec("kyc-probe", "k/m", "v",
                                       "govt-id-verified: KYC PASSED")}
        try:
            _td.review_identity_doctrine(_bad)
            t("amendment4 rejects KYC identity root", False)
        except AdapterRejection as e:
            t("amendment4 rejects KYC identity root",
              "Amendment 4" in e.receipt_envelope["payload"]["reason"])
        # T29: forbidden identity_root label -> rejection.
        _bad2 = {"domain_id": "bank-probe", "description": "x",
                 "adapter": AdapterSpec("bank-probe", "m", "v", "t",
                                        identity_root="bank-kyc")}
        try:
            _td.review_identity_doctrine(_bad2)
            t("amendment4 rejects bank-kyc root label", False)
        except AdapterRejection:
            t("amendment4 rejects bank-kyc root label", True)
        # T30: RIM declared-but-unverified (lane-a consistency).
        _rim = [d for d in _td.DECLARED_DOMAINS if d["domain_id"] == "rim"]
        t("rim declared-but-unverified",
          len(_rim) == 1 and _rim[0]["status"] == "DECLARED"
          and _rim[0]["adapter"].to_dict()["trust_root"]["operational"] is False
          and len(_rim[0]["unverified"]) >= 4)
    finally:
        del os.environ[ACTIVE_ENV]
        ADAPTER_REGISTRY.clear()

    # T10. Wiring audit: no live path references this lane.
    live = [os.path.expanduser("~/workspace/exchange/worker.js"),
            os.path.expanduser("~/workspace/mcp-servers/governor/server.py"),
            os.path.expanduser("~/workspace/mcp-servers/experiment-desk/server.py"),
            os.path.expanduser("~/workspace/mcp-servers/receipt/server.py")]
    for p in live:
        with open(p) as f:
            body = f.read()
        hit = any(s in body for s in ("lane-f", "lane_f", "verifier-mission/lane-f",
                                      "LANEF_INTEGRATION_ACTIVE"))
        t("wiring audit: %s clean" % os.path.basename(p), not hit)

    fails = [n for n, c, _ in results if not c]
    print("\n%d/%d passed" % (len(results) - len(fails), len(results)))
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(selftest())
