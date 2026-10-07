# verifier.py — Generic local signed-attestation verifier (LANE E, standalone organelle).
#
# CANONICAL LAWS (Zackary, 2026-10-06 — candidate laws of the general
# information-verification machine; replace all earlier phrasings):
#   L1: Names don't create provenance.
#   L2: Assertions don't create evidence.
#   L3: Observation doesn't create authority.
#   L4: A verifier that cannot reject is not a verifier.
#
# SUBSTRATE CORE LOOP: information -> observe -> record -> relate ->
# calculate -> decide. Every pipeline stage maps to one node; every arrow
# stays inspectable in the receipt. Reductions that are NOT safe are
# preserved: VALID_SIGNATURE != VALID_ATTESTATION != SUPPORTED != AUTHORIZED;
# CLAIMED != ESTABLISHED != AUTHORIZED.
#
# POSITIONING: the interoperability substrate UNDERNEATH SLSA / in-toto /
# Sigstore / SPIFFE / SCITT / NRAS / Kubernetes / OCI — not a competitor.
# "Give me any signed/attested/provenance-bearing thing and I'll tell you
# exactly what it establishes, what relationship it proves, what
# authorization it does NOT prove, and what policy decision follows."
#
# CLAIM TRIPLE SPLIT (mechanical, never collapsed):
#   CLAIMED     — caller input, UNTRUSTED. Recorded verbatim; never consulted.
#   ESTABLISHED — verifier-derived, emitted as an in-toto Statement v1
#                 {_type, subject[], predicateType, predicate}. Built ONLY
#                 from signature-validated payload + domain config.
#   AUTHORIZED  — policy output. decide_policy() sees ONLY established.
#
# STANDALONE: no integration with resolve/Exchange (gated separately).

import base64
import hashlib
import hmac
import json
import os
import time
import uuid
from dataclasses import dataclass, field

import es384

RECEIPTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "receipts")
KEYFILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".receipt_key")

LAWS = {
    1: "Names don't create provenance.",
    2: "Assertions don't create evidence.",
    3: "Observation doesn't create authority.",
    4: "A verifier that cannot reject is not a verifier.",
}

# Substrate core loop nodes. Stage -> node mapping is fixed below.
NODES = ("observe", "record", "relate", "calculate", "decide")

# ---------------------------------------------------------------- receipts

def _b64u_decode(s):
    if isinstance(s, bytes):
        s = s.decode("ascii")
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def _b64u_encode(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _receipt_key():
    if not os.path.exists(KEYFILE):
        with open(KEYFILE, "wb") as f:
            f.write(os.urandom(32))
        os.chmod(KEYFILE, 0o600)
    with open(KEYFILE, "rb") as f:
        return f.read()


def _sign_receipt(canonical: bytes) -> str:
    return hmac.new(_receipt_key(), canonical, hashlib.sha256).hexdigest()


def _store_receipt(receipt):
    os.makedirs(RECEIPTS_DIR, exist_ok=True)
    path = os.path.join(RECEIPTS_DIR, receipt["receipt_id"] + ".json")
    with open(path, "w") as f:
        json.dump(receipt, f, indent=2, sort_keys=True)


def _finalize_receipt(receipt):
    canonical = json.dumps(receipt, sort_keys=True,
                           separators=(",", ":")).encode()
    receipt["receipt_sig"] = _sign_receipt(canonical)
    receipt["receipt_sig_note"] = (
        "HMAC-SHA256 with machine-local key: proves this receipt was "
        "minted by this verifier instance. NOT a trust root. "
        "(Sigstore/Rekor analog: our receipts/ log is the append-only "
        "transparency record of verification events.)")
    _store_receipt(receipt)
    return receipt


def _receipt_canonical_bytes(receipt):
    """The exact bytes the mint path signed: the receipt minus its
    signature and signature note, canonicalized."""
    doc = dict(receipt)
    doc.pop("receipt_sig", None)
    doc.pop("receipt_sig_note", None)
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()


def verify_receipt(receipt_or_id):
    """Amendment 5 (E-H1/H2): the verify path the mint path was missing.

    L4: a verifier that cannot reject is not a verifier — a receipt
    whose HMAC cannot be re-verified is not tamper-evidence.

    Accepts a receipt_id (loads from the local receipts/ store) or a
    receipt dict. Returns (ok: bool, detail: str). A receipt with a
    flipped authz_verdict (DENY->AUTHORIZED) fails the HMAC check: the
    forgery is DETECTABLE by this codebase now.
    """
    if isinstance(receipt_or_id, str):
        path = os.path.join(RECEIPTS_DIR, receipt_or_id + ".json")
        if not os.path.exists(path):
            return False, f"unknown receipt_id: {receipt_or_id!r}"
        with open(path) as f:
            receipt = json.load(f)
    elif isinstance(receipt_or_id, dict):
        receipt = receipt_or_id
    else:
        return False, "verify_receipt: expected receipt_id or receipt dict"
    sig = receipt.get("receipt_sig")
    if not sig:
        return False, "no receipt_sig present: not a minted receipt"
    expected = hmac.new(_receipt_key(), _receipt_canonical_bytes(receipt),
                        hashlib.sha256).hexdigest()
    if hmac.compare_digest(expected, str(sig)):
        return True, "HMAC valid: receipt is as minted by this verifier"
    return False, ("HMAC MISMATCH: receipt bytes differ from what was "
                   "minted — tampered copy REJECTed")


def mint_rejection_receipt(trust_domain_name, stage, detail, adapter_name="",
                           laws=(4,), node="decide"):
    """Receipt for a rejection outside the token pipeline. L4: a verifier
    that cannot reject is not a verifier — so every rejection is receipted."""
    return _finalize_receipt({
        "receipt_id": "att-" + uuid.uuid4().hex[:12],
        "ts": time.time(),
        "trust_domain": trust_domain_name,
        "adapter": adapter_name,
        "sig_verdict": "INVALID_SIGNATURE",
        "attest_verdict": "INVALID_ATTESTATION",
        "supported_verdict": "NOT_EVALUATED",
        "authz_verdict": "NOT_EVALUATED",
        "claimed": {"note": "no caller claim presented at this stage"},
        "established": {"establishes": []},
        "authorized": {"decision": "DENY",
                       "basis": "no evidence established; fail closed"},
        "loop": {"decide": f"DENY at {stage}: {detail}"},
        "checks": [{"stage": stage, "verdict": "FAIL", "detail": detail,
                    "laws": list(laws), "node": node}],
        "laws": [{"id": i, "statement": LAWS[i]} for i in (1, 2, 3, 4)],
    })


# ---------------------------------------------------------------- trust config

@dataclass
class PolicyRule:
    action: str
    require: dict = field(default_factory=dict)  # measurement claim -> value
    effect: str = "allow"                        # allow | deny (explicit)


@dataclass
class ClaimPolicy:
    required_claims: list = field(default_factory=list)
    att_result_claim: str = ""
    att_result_must_be: object = True
    nonce_claim: str = "eat_nonce"   # SPIFFE: "aud" (audience binding)
    subject_claim: str = "sub"
    expected_digests: dict = field(default_factory=dict)
    # OCI-referrers semantic: subject/artifact digest pinning.
    # {"submods.GPU-0": "sha256hex", ...} — mismatch -> UNSUPPORTED.
    rules: list = field(default_factory=list)   # [PolicyRule]; default DENY
    max_clock_skew_sec: int = 60
    # OPA/Rego semantics stolen: deny-by-default, data-driven ordered rules,
    # explicit effects. Rego equivalent of the engine:
    #   default authorized = false
    #   authorized { some r in input.rules; r.effect=="allow";
    #                input.action==r.action;
    #                every k,v in r.require { input.measurements[k]==v } }


@dataclass
class TrustDomain:
    """Explicit trust configuration. Never derived from a URL at verify time.
    (SCITT steal: trust anchors explicit, published, auditable.)"""
    name: str
    issuer: str
    jwks: dict = field(default_factory=dict)   # kid -> {"x": int, "y": int}
    pinned_key_ids: set = field(default_factory=set)
    allowed_algorithms: set = field(default_factory=lambda: {"ES384"})
    claim_policy: ClaimPolicy = field(default_factory=ClaimPolicy)
    rotation_log: list = field(default_factory=list)  # append-only

    def add_key(self, kid, x, y):
        """Explicit key rotation. Logged; never silent. (L1)"""
        if not (0 <= x < es384.P and 0 <= y < es384.P and es384.on_curve(x, y)):
            raise ValueError(f"key {kid}: not a valid P-384 point")
        if kid in self.jwks:
            raise ValueError(f"key {kid}: already present (revoke first)")
        self.jwks[kid] = {"x": x, "y": y}
        self.pinned_key_ids.add(kid)
        self.rotation_log.append(
            {"ts": time.time(), "event": "KEY_ADDED", "kid": kid})

    def revoke_key(self, kid):
        if kid not in self.jwks:
            raise ValueError(f"key {kid}: not present")
        del self.jwks[kid]
        self.pinned_key_ids.discard(kid)
        self.rotation_log.append(
            {"ts": time.time(), "event": "KEY_REVOKED", "kid": kid})


class TrustRegistry:
    """Trust-domain registry. Domains plug in without rebuilding the verifier:
    #1 nvidia-nras (EAT), #2 spiffe (JWT-SVID). TPM/TEE, Sigstore-bundle,
    SCITT-statement adapters slot in the same way."""

    def __init__(self):
        self.domains = {}

    def register(self, domain: TrustDomain):
        if domain.name in self.domains:
            raise ValueError(f"domain {domain.name} already registered")
        self.domains[domain.name] = domain

    def get(self, name):
        return self.domains.get(name)


# ---------------------------------------------------------------- domain adapters

class _Reject(Exception):
    def __init__(self, stage, detail, laws=(4,), node="observe"):
        super().__init__(f"{stage}: {detail}")
        self.stage = stage
        self.detail = detail
        self.laws = tuple(laws)
        self.node = node


def _json_no_dup(raw_bytes, what):
    def hook(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise _Reject("STRUCTURAL", f"duplicate claim {k!r} in {what}",
                              (2,), "observe")
            d[k] = v
        return d
    return json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=hook)


def _parse_jwt(raw):
    """Shared JWT parse: bytes -> (header, payload, signing_input, sig)."""
    parts = raw.split(b".")
    if len(parts) != 3:
        raise _Reject("STRUCTURAL", "token must have exactly 3 parts",
                      (2,), "observe")
    try:
        header = _json_no_dup(_b64u_decode(parts[0]), "header")
        payload = _json_no_dup(_b64u_decode(parts[1]), "payload")
    except _Reject:
        raise
    except Exception as e:
        raise _Reject("STRUCTURAL", f"base64/json decode failed: {e}",
                      (2,), "observe")
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise _Reject("STRUCTURAL", "header/payload must be JSON objects",
                      (2,), "observe")
    try:
        sig = _b64u_decode(parts[2])
    except Exception as e:
        raise _Reject("STRUCTURAL", f"signature b64 decode failed: {e}",
                      (2,), "observe")
    return header, payload, parts[0] + b"." + parts[1], sig


class DomainAdapter:
    domain_name = None

    def parse_token(self, raw: bytes):
        raise NotImplementedError

    def check_issuer(self, payload, domain):
        """(ok, detail). L1: names don't create provenance — the issuer name
        in the token is checked against OUR pinned expectation."""
        raise NotImplementedError

    def predicate_type(self, payload):
        raise NotImplementedError

    def subject_digests(self, payload):
        """{algo: hex} for the in-toto subject. OCI-referrers semantic:
        the statement binds to artifact digests, not tags."""
        return {}

    def relationship_statement(self, payload):
        raise NotImplementedError

    def claimed_fields(self, payload):
        """Caller-asserted bytes inside the signed envelope (e.g. Nitro
        `user_data`). Tagged CLAIMED at parse; signature validity NEVER
        promotes them (L2). Default: none."""
        return {}


class NrasEatAdapter(DomainAdapter):
    """Trust domain #1: NVIDIA NRAS. EAT-as-JWT, ES384,
    iss=https://nras.attestation.nvidia.com, nonce claim `eat_nonce`,
    verdict `x-nvidia-overall-att-result`, per-GPU digests `submods`.
    NRAS is the evidence ISSUER; this verifier is the relying party and
    final policy judge. (L1, L3)"""
    domain_name = "nvidia-nras"

    def parse_token(self, raw):
        return _parse_jwt(raw)

    def check_issuer(self, payload, domain):
        ok = payload.get("iss") == domain.issuer
        return ok, (f"iss={domain.issuer} (pinned)" if ok
                   else f"iss={payload.get('iss')!r} != {domain.issuer!r}")

    def predicate_type(self, payload):
        return "https://nvidia.com/nras/eat/v1"

    def subject_digests(self, payload):
        submods = payload.get("submods") or {}
        return {f"submods.{k}": v for k, v in submods.items()
                if isinstance(v, str)}

    def relationship_statement(self, payload):
        sub = payload.get("sub")
        return (f"issuer attests gpu-measurements about subject {sub!r} "
                f"(predicate: x-nvidia-overall-att-result, submods)")


class SpiffeAdapter(DomainAdapter):
    """Trust domain #2: SPIFFE/SPIRE workload identity (JWT-SVID).
    sub=spiffe://<trust-domain>/<path> (required), aud names the intended
    recipient (required; doubles as the challenge binding — our nonce_claim
    is "aud"), exp required. iss optional per SPIFFE spec: when absent the
    issuer is derived from the trust domain in sub. L1: the SPIFFE ID is a
    name; provenance comes from the pinned issuer key + trust-domain match,
    not from the string itself."""
    domain_name = "spiffe"

    def __init__(self, trust_domain):
        self.trust_domain = trust_domain  # e.g. "prod.example.com"

    def parse_token(self, raw):
        return _parse_jwt(raw)

    def check_issuer(self, payload, domain):
        sub = payload.get("sub") or ""
        td_ok = (sub == f"spiffe://{self.trust_domain}" or
                 sub.startswith(f"spiffe://{self.trust_domain}/"))
        if not td_ok:
            return False, (f"sub={sub!r} not in trust domain "
                           f"spiffe://{self.trust_domain}")
        iss = payload.get("iss")
        if iss is not None and iss != domain.issuer:
            return False, f"iss={iss!r} != pinned {domain.issuer!r}"
        return True, (f"workload {sub} in trust domain "
                      f"spiffe://{self.trust_domain} (pinned)")

    def predicate_type(self, payload):
        return "https://spiffe.io/jwt-svid/v1"

    def relationship_statement(self, payload):
        return (f"trust domain attests workload identity {payload.get('sub')!r} "
                f"for audience {payload.get('aud')!r}")


def spiffe_domain(name, issuer, trust_domain, expected_audience):
    """Build a TrustDomain for a SPIFFE trust domain with ES384 keys."""
    return TrustDomain(
        name=name, issuer=issuer,
        allowed_algorithms={"ES384"},
        claim_policy=ClaimPolicy(
            required_claims=["sub", "aud", "exp"],
            nonce_claim="aud",
            att_result_claim="",
            rules=[],
        ),
    )


@dataclass
class AttestationEvidence:
    # CLAIM TRIPLE SPLIT — never collapsed.
    claimed: dict = field(default_factory=dict)      # caller input, UNTRUSTED
    established: dict = field(default_factory=dict)  # verifier-derived
    authorized: dict = field(default_factory=dict)   # policy output
    issuer: object = None
    subject: object = None
    nonce: object = None
    issued_at: object = None
    expires_at: object = None
    raw_bytes: bytes = b""
    signature: bytes = b""
    verification_receipt: object = None


# ---------------------------------------------------------------- JWKS loading

def load_jwks_keys(jwks_doc):
    """JWKS -> {kid: (x, y)}. Fail closed. L1: a URL is never the trust root
    merely because DNS/HTTPS returns it — only pinned, validated keys enter."""
    if not isinstance(jwks_doc, dict) or "keys" not in jwks_doc:
        raise _Reject("JWKS_LOAD", "document has no 'keys' member", (1,),
                      "record")
    keys = jwks_doc["keys"]
    if not isinstance(keys, list) or not keys:
        raise _Reject("JWKS_LOAD", "empty JWKS: no keys", (1, 4), "record")
    out = {}
    for i, k in enumerate(keys):
        kid = k.get("kid")
        if not kid:
            raise _Reject("JWKS_LOAD", f"key index {i} has no kid", (1,),
                          "record")
        if kid in out:
            raise _Reject("JWKS_LOAD", f"duplicate kid {kid!r} in JWKS", (1,),
                          "record")
        if k.get("kty") != "EC" or k.get("crv") != "P-384":
            raise _Reject("JWKS_LOAD",
                          f"key {kid!r}: kty={k.get('kty')} crv={k.get('crv')} "
                          f"(expected EC/P-384 for ES384)", (1,), "record")
        try:
            x = int.from_bytes(_b64u_decode(k["x"]), "big")
            y = int.from_bytes(_b64u_decode(k["y"]), "big")
        except Exception as e:
            raise _Reject("JWKS_LOAD",
                          f"key {kid!r}: malformed coordinates: {e}", (1,),
                          "record")
        if not (0 <= x < es384.P and 0 <= y < es384.P and es384.on_curve(x, y)):
            raise _Reject("JWKS_LOAD", f"key {kid!r}: not a P-384 point",
                          (1,), "record")
        out[kid] = (x, y)
    return out


# ---------------------------------------------------------------- the verifier

def verify_attestation(raw, domain: TrustDomain, adapter: DomainAdapter,
                       expected_nonce, claimed=None, action=None, now=None):
    """Core loop: observe -> record -> relate -> calculate -> decide.
    `claimed` is UNTRUSTED caller want: recorded verbatim, NEVER consulted.
    Returns (receipt, evidence). Fail closed; every rejection is receipted."""
    now = time.time() if now is None else now
    claimed = dict(claimed or {})
    checks = []
    evidence = AttestationEvidence(claimed=dict(claimed))
    established = {"establishes": []}
    loop = {}

    def check(stage, node, ok, detail, laws):
        checks.append({"stage": stage, "node": node,
                       "verdict": "PASS" if ok else "FAIL",
                       "detail": detail, "laws": list(laws)})
        return ok

    def finish(sig_v, att_v, sup_v, auth_v, auth_basis=""):
        evidence.established = established
        evidence.authorized = {"decision": auth_v, "basis": auth_basis,
                               "action": action}
        receipt = {
            "receipt_id": "att-" + uuid.uuid4().hex[:12],
            "ts": now,
            "trust_domain": domain.name,
            "adapter": adapter.domain_name,
            "sig_verdict": sig_v,
            "attest_verdict": att_v,
            "supported_verdict": sup_v,
            "authz_verdict": auth_v,
            "claimed": {"value": evidence.claimed,
                        "note": "UNTRUSTED caller input. Recorded verbatim; "
                                "never consulted by establishment or policy. "
                                "(L3: observation doesn't create authority.)"},
            "established": established,
            "authorized": evidence.authorized,
            "loop": loop,
            "checks": checks,
            "laws": [{"id": i, "statement": LAWS[i]} for i in (1, 2, 3, 4)],
        }
        _finalize_receipt(receipt)
        evidence.verification_receipt = receipt["receipt_id"]
        return receipt, evidence

    def fail(stage, node, detail, laws, sig_v="INVALID_SIGNATURE"):
        check(stage, node, False, detail, laws)
        loop["decide"] = f"DENY: {stage} failed ({detail})"
        return finish(sig_v, "INVALID_ATTESTATION", "NOT_EVALUATED",
                      "NOT_EVALUATED")

    # ---- OBSERVE: bytes -> structured artifact (L2: evidence must be an
    # ---- artifact with structure, not a bare assertion)
    if not isinstance(raw, (bytes, bytearray)) or not raw:
        return fail("STRUCTURAL", "observe", "empty or non-bytes input",
                    (2, 4))
    try:
        header, payload, signing_input, sig = adapter.parse_token(bytes(raw))
        check("STRUCTURAL", "observe", True,
              "3-part token, header/payload valid JSON", (2,))
        loop["observe"] = "token parsed: header/payload/signature separated"
    except _Reject as r:
        return fail(r.stage, r.node, r.detail, r.laws)

    # ---- RECORD: pin the crypto (L1: the caller must not choose the
    # ---- algorithm or mint the key)
    alg = header.get("alg")
    if alg not in domain.allowed_algorithms:
        return fail("ALG", "record",
                    f"alg={alg!r} not in allowed "
                    f"{sorted(domain.allowed_algorithms)} "
                    f"(algorithm confusion rejected)", (1,))
    check("ALG", "record", True, f"alg={alg} pinned", (1,))
    kid = header.get("kid")
    if not kid or kid not in domain.jwks or kid not in domain.pinned_key_ids:
        return fail("KID", "record",
                    f"kid={kid!r} not in pinned trust set", (1,))
    key = domain.jwks[kid]
    check("KID", "record", True, f"kid={kid} pinned", (1,))
    if not es384.es384_verify(key["x"], key["y"], signing_input, sig):
        return fail("SIGNATURE", "record", "ES384 verification failed", (1,))
    check("SIGNATURE", "record", True,
          f"ES384 valid under pinned kid={kid}", (1,))
    established["establishes"].append("SIGNATURE_VALID")
    loop["record"] = f"ES384 signature recorded valid under pinned kid={kid}"
    sig_v = "VALID_SIGNATURE"

    # ---- RELATE: bind evidence to our trust config (issuer pin, challenge,
    # ---- freshness, required claims). This is where ESTABLISHED is built —
    # ---- never from `claimed`.
    ok, detail = adapter.check_issuer(payload, domain)
    if not ok:
        return fail("ISSUER", "relate", detail, (1,), sig_v=sig_v)
    check("ISSUER", "relate", True, detail, (1,))
    established["establishes"].append("ISSUER_PINNED")

    nonce_claim = domain.claim_policy.nonce_claim
    got_nonce = payload.get(nonce_claim)
    # aud may be a list (SPIFFE): binding holds if our audience is named.
    if isinstance(got_nonce, list):
        nonce_ok = expected_nonce in got_nonce
    else:
        nonce_ok = got_nonce == expected_nonce
    if not nonce_ok:
        return fail("NONCE", "relate",
                    f"{nonce_claim} does not bind to our challenge "
                    f"(L2: replayed/caller-minted blob rejected)", (2,),
                    sig_v=sig_v)
    check("NONCE", "relate", True,
          f"{nonce_claim} binds evidence to our challenge", (2,))
    established["establishes"].append("NONCE_BOUND")

    skew = domain.claim_policy.max_clock_skew_sec
    iat, exp = payload.get("iat"), payload.get("exp")
    if not isinstance(exp, (int, float)):
        return fail("EXP", "relate", "exp missing or non-numeric (fail closed)",
                    (4,), sig_v=sig_v)
    if exp <= now:
        return fail("EXP", "relate", f"expired (exp={exp} <= now={now})",
                    (4,), sig_v=sig_v)
    check("EXP", "relate", True, f"exp={exp} > now", (4,))
    if iat is not None:
        if not isinstance(iat, (int, float)) or iat > now + skew:
            return fail("IAT", "relate",
                        f"iat={iat} in the future (skew={skew}s)", (4,),
                        sig_v=sig_v)
        check("IAT", "relate", True, f"iat={iat}", (4,))
    else:
        check("IAT", "relate", True, "iat absent (not required)", (4,))
    established["establishes"].append("FRESH")

    for rc in domain.claim_policy.required_claims:
        if payload.get(rc) is None:
            return fail("REQUIRED_CLAIM", "relate",
                        f"missing required claim {rc!r}", (2,), sig_v=sig_v)
    check("REQUIRED_CLAIM", "relate", True,
          f"required present: {domain.claim_policy.required_claims}", (2,))
    established["establishes"].append("CLAIMS_PRESENT")

    pol = domain.claim_policy
    measurements = {rc: payload.get(rc) for rc in pol.required_claims}
    if pol.att_result_claim:
        measurements[pol.att_result_claim] = payload.get(pol.att_result_claim)
    # SLSA vocabulary consumed (not implemented): pass build provenance
    # fields through into the predicate verbatim when present.
    for sk in ("buildDefinition", "runDetails", "builder", "buildType",
               "materials", "invocation"):
        if sk in payload:
            measurements[sk] = payload[sk]
    # ESTABLISHED as an in-toto Statement v1 (stolen shape, our derivation).
    sub = payload.get(pol.subject_claim)
    # Lane A portable finding: user_data-class caller-asserted bytes inside
    # signed envelopes stay CLAIMED — tagged at parse, never promoted.
    adapter_claimed = adapter.claimed_fields(payload)
    if adapter_claimed:
        evidence.claimed["adapter_tagged_claimed"] = adapter_claimed
    established.update({
        "signature": "VALID",
        "issuer": payload.get("iss"),
        "subject": sub,
        "nonce_bound": True,
        "fresh": True,
        "measurements": measurements,
        "relationship": adapter.relationship_statement(payload),
        "statement": {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": sub,
                         "digest": adapter.subject_digests(payload)}],
            "predicateType": adapter.predicate_type(payload),
            "predicate": measurements,
        },
    })
    loop["relate"] = ("evidence related to trust config: issuer pinned, "
                      "nonce bound, fresh, required claims present; "
                      "ESTABLISHED statement derived")
    evidence.issuer = payload.get("iss")
    evidence.subject = sub
    evidence.nonce = payload.get(nonce_claim)
    evidence.issued_at = iat
    evidence.expires_at = exp
    evidence.raw_bytes = bytes(raw)
    evidence.signature = sig
    att_v = "VALID_ATTESTATION"

    # ---- CALCULATE: does the evidence support the proposition? A genuine
    # ---- attestation of failure is VALID but does NOT SUPPORT "healthy".
    # ---- OCI-referrers semantic: subject digest pinning.
    sup_v = "SUPPORTED"
    if pol.att_result_claim:
        got = payload.get(pol.att_result_claim)
        if got != pol.att_result_must_be:
            check("SUPPORT", "calculate", False,
                  f"{pol.att_result_claim}={got!r} != {pol.att_result_must_be!r}: "
                  f"genuine attestation does not support the claim", (2,))
            sup_v = "UNSUPPORTED"
        else:
            check("SUPPORT", "calculate", True,
                  f"{pol.att_result_claim}={got!r} supports the claim", (2,))
            established["establishes"].append("SUPPORTS_CLAIM")
    for dkey, want in pol.expected_digests.items():
        got = adapter.subject_digests(payload).get(dkey)
        if got != want:
            check("DIGEST_PIN", "calculate", False,
                  f"subject digest {dkey}={got!r} != pinned {want!r} "
                  f"(OCI-referrers semantic: bind to digest, not name)",
                  (1, 2))
            sup_v = "UNSUPPORTED"
        else:
            check("DIGEST_PIN", "calculate", True,
                  f"subject digest {dkey} matches pin", (1,))
    if sup_v == "SUPPORTED":
        loop["calculate"] = "evidence supports the proposition"
    else:
        loop["calculate"] = ("evidence does NOT support the proposition "
                             "(valid attestation, unsupported claim)")

    # ---- DECIDE: local policy (L3). decide_policy sees ONLY established +
    # ---- policy + action. CLAIMED is structurally invisible. OPA/Rego
    # ---- semantics: deny-by-default, ordered data-driven rules.
    def decide_policy(established_only, policy, action_name):
        if action_name is None:
            return "NOT_EVALUATED", "no action requested"
        if established_only.get("signature") != "VALID":
            return ("UNAUTHORIZED",
                    "no valid signature established; deny by default")
        for rule in policy.rules:
            if rule.action != action_name:
                continue
            meas = established_only.get("measurements", {})
            if all(meas.get(k) == v for k, v in rule.require.items()):
                if rule.effect == "allow":
                    return ("AUTHORIZED",
                            f"action={action_name!r} allowed by local rule "
                            f"{rule.require}")
                return ("UNAUTHORIZED",
                        f"action={action_name!r} explicitly denied by local "
                        f"rule")
        return ("UNAUTHORIZED",
                f"action={action_name!r}: no allow rule matched "
                f"(default deny; attestation never self-authorizes)")

    auth_v, auth_basis = decide_policy(established, pol, action)
    check("POLICY", "decide", auth_v in ("AUTHORIZED", "NOT_EVALUATED"),
          auth_basis, (3,))
    loop["decide"] = f"{auth_v}: {auth_basis}"
    return finish(sig_v, att_v, sup_v, auth_v, auth_basis)


def receipt_selftest():
    """Amendment 5 (E-H1/H2): forgery-rejection test for verify_receipt.

    Mints a DENY receipt, verifies it, then tampers a copy
    (DENY->AUTHORIZED) and asserts the tamper is DETECTED. Returns
    exit-code semantics: 0 if all pass."""
    passed, failed = [], []

    def t(name, cond, detail=""):
        (passed if cond else failed).append(name)
        print(("PASS " if cond else "FAIL ") + name +
              (f" — {detail}" if detail and not cond else ""))

    r = mint_rejection_receipt("selftest-domain", "POLICY",
                               "forgery-rejection selftest")
    rid = r["receipt_id"]
    ok, why = verify_receipt(rid)
    t("genuine receipt verifies", ok is True, why)
    ok2, why2 = verify_receipt(r)
    t("genuine receipt dict verifies", ok2 is True, why2)

    # the lane-g E-H2 forgery, verbatim: flip authz in a COPY
    tampered = json.loads(json.dumps(r))
    tampered["authz_verdict"] = "AUTHORIZED"
    tampered["authorized"] = {"decision": "AUTHORIZED",
                              "basis": "forged by lane-g",
                              "action": "destroy:everything"}
    ok3, why3 = verify_receipt(tampered)
    t("tampered copy (DENY->AUTHORIZED) REJECTed",
      ok3 is False and "MISMATCH" in why3, why3)

    # subtler: flip a single check detail, keep verdicts
    tampered2 = json.loads(json.dumps(r))
    tampered2["checks"][0]["detail"] = "rewritten by mallory"
    ok4, why4 = verify_receipt(tampered2)
    t("single-field tamper REJECTed", ok4 is False, why4)

    ok5, why5 = verify_receipt("nonexistent-receipt-id")
    t("unknown receipt_id REJECTed", ok5 is False, why5)

    nosig = json.loads(json.dumps(r))
    del nosig["receipt_sig"]
    ok6, why6 = verify_receipt(nosig)
    t("missing receipt_sig REJECTed", ok6 is False, why6)

    print(f"\n{len(passed)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    import sys as _sys
    _sys.exit(receipt_selftest())
