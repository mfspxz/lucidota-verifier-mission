"""Local EAT verification for the nvidia-nras trust domain.

Canonical laws (invariants.py): INV1 Names don't create provenance.
INV2 Assertions don't create evidence. INV3 Observation doesn't create
authority. INV4 A verifier that cannot reject is not a verifier.

Epistemic stages, NEVER collapsed:
  PARSE            -> token is a JWT; every payload claim tagged CLAIMED
  KEY_RESOLUTION   -> kid maps to a trusted key (fail closed) [INV1, INV4]
  SIGNATURE        -> ES384 verifies => signed claims become ESTABLISHED:*
                     (verifier-derived), never AUTHORIZED [INV2]
  CLAIMS           -> iss/nonce/iat/exp checked against OUR policy
  POLICY_DECISION  -> claim_policy applied => ACCEPT / REJECT [INV4]

CLAIM_KIND triple split: CLAIMED (caller-declared) vs ESTABLISHED
(verifier-derived) vs AUTHORIZED (policy output). A valid NRAS signature
establishes at most ESTABLISHED:MEASUREMENT -- this module has NO code
path that emits AUTHORIZED [INV3].
"""
from __future__ import annotations

import base64
import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

from invariants import (
    AUTHORIZED, CLAIMED, EST_ATTEST_VERDICT, EST_BINDING, EST_FRESHNESS,
    EST_ISSUER, EST_MEASUREMENT,
)
from jwks import KeyResolutionError, KeySet, b64u_decode, key_fingerprint, resolve_key
from trust_config import TrustDomainConfig


# ---------------------------------------------------------------- verdicts

@dataclass
class Stage:
    name: str
    status: str          # PASS | FAIL
    detail: str
    evidence: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AttestationVerdict:
    """The verifier's judgment. Rejections carry receipts, not just exceptions."""
    decision: str        # ACCEPT | REJECT
    reason_code: str     # machine-readable, e.g. INVALID_SIGNATURE
    stages: List[Stage]
    # CLAIM_KIND triple split per claim name: CLAIMED | ESTABLISHED:* ;
    # AUTHORIZED must NEVER appear (INV3).
    claim_kinds: Dict[str, str] = field(default_factory=dict)
    # The five adapter questions, answered per verification:
    who_claims: Dict[str, Any] = field(default_factory=dict)
    what_was_signed: Dict[str, Any] = field(default_factory=dict)
    trust_root: Dict[str, Any] = field(default_factory=dict)
    establishes: List[str] = field(default_factory=list)
    does_not_establish: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "decision": self.decision,
            "reason_code": self.reason_code,
            "stages": [s.__dict__ for s in self.stages],
            "claim_kinds": self.claim_kinds,
            "who_claims": self.who_claims,
            "what_was_signed": self.what_was_signed,
            "trust_root": self.trust_root,
            "establishes": self.establishes,
            "does_not_establish": self.does_not_establish,
        }


# ---------------------------------------------------------------- helpers

def _ec_public_key(jwk: dict):
    """Build a P-384 public key from JWK x/y. Raises on malformed/off-curve."""
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-384":
        raise ValueError(f"unsupported key type/curve: {jwk.get('kty')}/{jwk.get('crv')}")
    x = int.from_bytes(b64u_decode(jwk["x"]), "big")
    y = int.from_bytes(b64u_decode(jwk["y"]), "big")
    numbers = ec.EllipticCurvePublicNumbers(x, y, ec.SECP384R1())
    return numbers.public_key()  # validates point-on-curve


def _jws_to_der(sig: bytes) -> bytes:
    if len(sig) != 96:
        raise ValueError(f"ES384 signature must be 96 bytes, got {len(sig)}")
    r = int.from_bytes(sig[:48], "big")
    s = int.from_bytes(sig[48:], "big")
    return encode_dss_signature(r, s)


# ---------------------------------------------------------------- verify

def _no_duplicate_keys(pairs):
    """object_pairs_hook: JSON objects must not repeat a name.

    RFC 8259 leaves duplicate names implementation-defined; Python's
    json.loads silently last-wins, which lets an attacker smuggle a
    first-seen negative claim (e.g. "x-nvidia-overall-att-result":false)
    past policy by appending a duplicate true. Any duplicate name is a
    structural rejection (A-14). Applies at every nesting level.
    """
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate JSON name: {k!r}")
        obj[k] = v
    return obj


def verify_eat(
    token: str,
    expected_nonce: str,
    config: TrustDomainConfig,
    keyset: "KeySet",
    now: Optional[float] = None,
) -> AttestationVerdict:
    """Verify an NRAS-issued EAT locally. No network. Returns verdict + evidence."""
    now = now if now is not None else time.time()
    stages: List[Stage] = []
    # CLAIM_KIND: every presented claim starts CLAIMED (caller-declared).
    claim_kinds: Dict[str, str] = {}

    def reject(code: str, stage_name: str, detail: str, ev: dict = None) -> AttestationVerdict:
        stages.append(Stage(stage_name, "FAIL", detail, ev or {}))
        return _finalize("REJECT", code, stages, config, claim_kinds=claim_kinds)

    # ---- PARSE ------------------------------------------------------------
    try:
        h_b64, p_b64, s_b64 = token.split(".")
        header = json.loads(b64u_decode(h_b64).decode("utf-8"),
                            object_pairs_hook=_no_duplicate_keys)
        payload = json.loads(b64u_decode(p_b64).decode("utf-8"),
                             object_pairs_hook=_no_duplicate_keys)
        signature = b64u_decode(s_b64)
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    except ValueError as e:
        if "duplicate JSON name" in str(e):
            return reject("DUPLICATE_CLAIM", "PARSE",
                          f"duplicate claim name in token JSON: {e}")
        return reject("MALFORMED_TOKEN", "PARSE", f"token is not a parseable JWT: {e}")
    except Exception as e:
        return reject("MALFORMED_TOKEN", "PARSE", f"token is not a parseable JWT: {e}")
    claim_kinds.update({name: CLAIMED for name in payload})
    stages.append(Stage("PARSE", "PASS", "JWT structure parsed; all payload claims CLAIMED",
                        {"header_keys": sorted(header.keys()),
                         "payload_keys": sorted(payload.keys())}))

    # ---- header policy: alg is checked, never trusted ---------------------
    alg = header.get("alg")
    kid = header.get("kid")
    if alg not in config.allowed_algorithms:
        return reject("ALG_NOT_ALLOWED", "KEY_RESOLUTION",
                      f"header alg {alg!r} not in policy allowlist {sorted(config.allowed_algorithms)}",
                      {"alg": alg})
    if not kid:
        return reject("KID_MISSING", "KEY_RESOLUTION", "no kid in header")

    # ---- KEY_RESOLUTION ---------------------------------------------------
    try:
        jwk = resolve_key(keyset, kid, config)
        pub = _ec_public_key(jwk)
    except KeyResolutionError as e:
        return reject("KEY_RESOLUTION_FAILED", "KEY_RESOLUTION", str(e), {"kid": kid})
    except Exception as e:
        return reject("KEY_MALFORMED", "KEY_RESOLUTION", f"key material unusable: {e}", {"kid": kid})
    fp = key_fingerprint(jwk)
    stages.append(Stage("KEY_RESOLUTION", "PASS", f"kid resolved to pinned/trusted P-384 key",
                        {"kid": kid, "key_fingerprint_sha256": fp,
                         "x5c_certs": len(jwk.get("x5c", []))}))

    # alg/key consistency: ES384 requires P-384. (Header alg already allowlisted;
    # the key's curve is authoritative, the header's word is not.)
    if alg == "ES384" and (jwk.get("crv") != "P-384"):
        return reject("ALG_KEY_MISMATCH", "KEY_RESOLUTION",
                      f"alg ES384 requires P-384 key, got {jwk.get('crv')}", {"kid": kid})

    # ---- SIGNATURE --------------------------------------------------------
    try:
        pub.verify(_jws_to_der(signature), signing_input, ec.ECDSA(hashes.SHA384()))
    except (InvalidSignature, ValueError) as e:
        return reject("INVALID_SIGNATURE", "SIGNATURE",
                      f"ES384 signature does not verify: {type(e).__name__}",
                      {"kid": kid})
    stages.append(Stage("SIGNATURE", "PASS",
                        "ES384 signature valid. Claims are now VERIFIED_EVIDENCE -- "
                        "signed-by-NRAS, NOT truth, NOT authorization.",
                        {"kid": kid, "alg": "ES384"}))

    # ---- CLAIMS (against OUR policy) --------------------------------------
    policy = config.claim_policy
    iss = payload.get("iss")
    if iss != config.issuer:
        return reject("ISSUER_MISMATCH", "CLAIMS",
                      f"iss {iss!r} != trusted issuer {config.issuer!r}", {"iss": iss})
    claim_kinds["iss"] = EST_ISSUER
    stages.append(Stage("CLAIMS_ISS", "PASS", "issuer matches pinned trust anchor",
                        {"iss": iss}))

    if policy.require_eat_nonce:
        nonce = payload.get("eat_nonce")
        if not nonce or nonce != expected_nonce:
            return reject("NONCE_MISMATCH", "CLAIMS",
                          "eat_nonce absent or != our challenge (replay protection)",
                          {"eat_nonce_present": bool(nonce)})
        claim_kinds["eat_nonce"] = EST_BINDING
        stages.append(Stage("CLAIMS_NONCE", "PASS", "eat_nonce binds EAT to our challenge", {}))

    iat = payload.get("iat")
    exp = payload.get("exp")
    skew = policy.max_clock_skew_seconds
    if not isinstance(iat, (int, float)) or not isinstance(exp, (int, float)):
        return reject("TIME_CLAIMS_MISSING", "CLAIMS", "iat/exp absent or non-numeric", {})
    if iat > now + skew:
        return reject("IAT_IN_FUTURE", "CLAIMS", f"iat {iat} beyond skew of now {now}", {})
    if now - iat > policy.max_token_age_seconds:
        return reject("TOKEN_TOO_OLD", "CLAIMS", "iat older than max_token_age", {"iat": iat})
    if exp <= now - skew:
        return reject("TOKEN_EXPIRED", "CLAIMS", f"exp {exp} <= now {now}", {"exp": exp})
    claim_kinds["iat"] = EST_FRESHNESS
    claim_kinds["exp"] = EST_FRESHNESS
    stages.append(Stage("CLAIMS_TIME", "PASS", "iat/exp fresh within policy", {"iat": iat, "exp": exp}))

    if policy.require_submods and "submods" not in payload:
        return reject("SUBMODS_MISSING", "CLAIMS", "per-GPU digests absent", {})
    if policy.require_submods:
        claim_kinds["submods"] = EST_MEASUREMENT
        stages.append(Stage("CLAIMS_SUBMODS", "PASS", "submods present",
                            {"submods_keys": sorted(payload["submods"].keys())
                             if isinstance(payload.get("submods"), dict) else type(payload.get("submods")).__name__}))

    # ---- POLICY_DECISION --------------------------------------------------
    # CRITICAL SEPARATION: signature valid + claims well-formed does NOT mean
    # the attestation is positive. The issuer's own verdict is policy input.
    att_result = payload.get("x-nvidia-overall-att-result")
    claim_kinds["x-nvidia-overall-att-result"] = EST_ATTEST_VERDICT
    if policy.require_att_result_true and att_result is not True:
        stages.append(Stage("POLICY_DECISION", "FAIL",
                            "signature VALID, claims well-formed, but NRAS verdict is "
                            f"not positive ({att_result!r}). VALID_SIGNATURE != VALID_ATTESTATION.",
                            {"x-nvidia-overall-att-result": att_result}))
        return _finalize("REJECT", "ATTESTATION_NEGATIVE", stages, config,
                         claim_kinds=claim_kinds,
                         who={"iss": iss, "kid": kid, "key_fingerprint_sha256": fp},
                         signed={"signing_input_sha256": hashlib.sha256(signing_input).hexdigest(),
                                 "payload_sha256": hashlib.sha256(
                                     b64u_decode(p_b64)).hexdigest()})
    stages.append(Stage("POLICY_DECISION", "PASS",
                        "all policy gates passed; relying-party decision is YES "
                        "for *this trust domain's evidence* -- still not an authorization",
                        {"x-nvidia-overall-att-result": att_result}))
    return _finalize("ACCEPT", "OK", stages, config,
                     claim_kinds=claim_kinds,
                     who={"iss": iss, "kid": kid, "key_fingerprint_sha256": fp},
                     signed={"signing_input_sha256": hashlib.sha256(signing_input).hexdigest(),
                             "payload_sha256": hashlib.sha256(b64u_decode(p_b64)).hexdigest()})


def _finalize(decision, reason_code, stages, config, claim_kinds=None,
              who=None, signed=None) -> AttestationVerdict:
    claim_kinds = dict(claim_kinds or {})
    # INV3 hard gate: this adapter NEVER emits AUTHORIZED. If it ever did,
    # that would be a semantic-promotion bug, not a feature.
    bad = [k for k, v in claim_kinds.items() if v == AUTHORIZED or "AUTHORIZ" in v]
    if bad:
        raise AssertionError(f"INV3 violation: AUTHORIZED leaked into claim_kinds: {bad}")
    return AttestationVerdict(
        decision=decision,
        reason_code=reason_code,
        stages=stages,
        claim_kinds=claim_kinds,
        who_claims=who or {"iss": config.issuer, "note": "unresolved -- see stages"},
        what_was_signed=signed or {},
        trust_root={
            "trust_domain": config.trust_domain,
            "issuer": config.issuer,
            "jwks_source": config.jwks_source,
            "allowed_algorithms": sorted(config.allowed_algorithms),
            "pin_mode": config.pin_mode,
            "verified_locally": True,
            "network_at_verify_time": False,
        },
        establishes=[
            "the byte-string presented was signed by the holder of the resolved P-384 private key",
            "the signer asserts the enclosed claims (iss, nonce, digests, verdict) as NRAS",
            "the EAT is bound to our challenge nonce (replay-resistant within freshness window)",
        ],
        does_not_establish=[
            "that any worker is AUTHORIZED to do anything (authorization is a separate sovereign decision)",
            "that the GPU measurements are true -- only that NRAS signed this statement about them",
            "that the key holder is honest -- only that the signature verifies under the pinned key",
            "anything about RIM bundles or revocation beyond what NRAS claims server-side (unverified here)",
        ],
    )
