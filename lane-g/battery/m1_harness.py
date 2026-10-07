#!/usr/bin/env python3
"""LANE G — synthetic disposable JWT/ES384/JWKS/EAT reference verifier.

A deliberately MINIMAL reference implementation of the lane-E message-1
spec, written from scratch for attack purposes only. All keys/nonces are
synthetic and disposable; nothing here touches real infrastructure.

The verifier enforces, in order:
  1. parse (header/payload/signature segments, JSON well-formedness)
  2. alg policy (exactly ES384; no 'none', no confusion)
  3. kid -> key resolution against a PINNED, freshness-checked JWKS
  4. signature verification (P-384, R||S 96-byte raw)
  5. issuer / audience / nonce / exp / iat claim checks
  6. policy check: claims acceptable for the requested action

Every REJECT names exactly one failed check (fail closed, never stacked
assertions). A returned ACCEPT means all gates passed.
"""
import base64
import hashlib
import json
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature)


def b64u_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64u_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class JWKSError(Exception):
    pass


class Verifier:
    EXPECTED_ISS = "https://nras.attestation.test"
    EXPECTED_AUD = "cute-city-verifier"
    ALLOWED_ACTIONS = {"read:telemetry"}
    CLOCK_SKEW = 30          # seconds
    JWKS_MAX_AGE = 300       # seconds

    def __init__(self, jwks: dict, fetched_at: float):
        """jwks: {kid: (x_bytes, y_bytes)} validated at fetch time."""
        self._keys = {}
        for kid, xy in jwks.items():
            x, y = xy
            self._keys[kid] = self._load_key(x, y)
        self._fetched_at = fetched_at

    @staticmethod
    def _load_key(x: bytes, y: bytes):
        if len(x) != 48 or len(y) != 48:
            raise JWKSError("EC coord length != 48 (P-384 required)")
        xi, yi = int.from_bytes(x, "big"), int.from_bytes(y, "big")
        try:
            nums = ec.EllipticCurvePublicNumbers(xi, yi, ec.SECP384R1())
            return nums.public_key()
        except ValueError as e:
            raise JWKSError(f"point not on P-384: {e}")

    def _jwks_fresh(self, now):
        age = now - self._fetched_at
        if age > self.JWKS_MAX_AGE:
            return False, f"JWKS stale (age {age:.0f}s > {self.JWKS_MAX_AGE}s)"
        if not self._keys:
            return False, "JWKS empty: no keys"
        return True, "JWKS fresh"

    def _reject(self, failed_check, note=""):
        return {"result": "REJECT", "failed_check": failed_check,
                "note": note, "accepted_checks": []}

    def verify(self, token: str, expected_nonce: str, now: float,
               requested_action: str = "read:telemetry"):
        ok = []  # accepted gates so far (diagnostic only)
        # --- 1. parse ---
        parts = token.split(".")
        if len(parts) != 3:
            return self._reject("parse", f"segments={len(parts)}, want 3")
        try:
            header = json.loads(b64u_decode(parts[0]))
            payload = json.loads(b64u_decode(parts[1]))
            sig = b64u_decode(parts[2])
        except Exception as e:
            return self._reject("parse", f"decode error: {type(e).__name__}")
        if not isinstance(header, dict) or not isinstance(payload, dict):
            return self._reject("parse", "header/payload not JSON objects")
        ok.append("parse")

        # --- duplicate claim names (raw-text check; JSON silently last-wins) ---
        raw_payload = b64u_decode(parts[1]).decode()
        names = [k for k in payload]
        for n in names:
            if raw_payload.count(f'"{n}"') > 1:
                return self._reject("duplicate_claim",
                                    f"claim '{n}' appears >1 in payload text")
        ok.append("no_duplicate_claims")

        # --- 2. alg policy ---
        alg = header.get("alg")
        if alg != "ES384":
            return self._reject("alg_policy",
                                f"alg={alg!r}: only ES384 accepted")
        ok.append("alg_policy")

        # --- 3. kid resolution (against freshness-checked JWKS) ---
        fresh, why = self._jwks_fresh(now)
        if not fresh:
            return self._reject("jwks_freshness", why)
        ok.append("jwks_freshness")
        kid = header.get("kid")
        if kid not in self._keys:
            return self._reject("kid_resolution",
                                f"kid={kid!r}: unknown key")
        ok.append("kid_resolution")

        # --- 4. signature (raw R||S, 96 bytes, P-384) ---
        if len(sig) != 96:
            return self._reject("signature",
                                f"sig len {len(sig)} != 96 (malformed ES384)")
        r = int.from_bytes(sig[:48], "big")
        s = int.from_bytes(sig[48:], "big")
        der = encode_dss_signature(r, s)
        try:
            self._keys[kid].verify(
                der, f"{parts[0]}.{parts[1]}".encode(), ec.ECDSA(hashes.SHA384()))
        except InvalidSignature:
            return self._reject("signature", "ES384 verify failed")
        ok.append("signature")

        # --- 5. claim checks ---
        if payload.get("iss") != self.EXPECTED_ISS:
            return self._reject("issuer", f"iss={payload.get('iss')!r}")
        ok.append("issuer")
        if payload.get("aud") != self.EXPECTED_AUD:
            return self._reject("audience", f"aud={payload.get('aud')!r}")
        ok.append("audience")
        nonce = payload.get("nonce")
        if not nonce or not isinstance(nonce, str):
            return self._reject("nonce", "missing/non-string nonce")
        if nonce != expected_nonce:
            return self._reject("nonce", "nonce mismatch")
        ok.append("nonce")
        exp = payload.get("exp")
        if not isinstance(exp, (int, float)):
            return self._reject("expiry", "missing/non-numeric exp")
        if now > exp + self.CLOCK_SKEW:
            return self._reject("expiry", f"exp={exp} < now={now:.0f}")
        ok.append("expiry")
        iat = payload.get("iat")
        if not isinstance(iat, (int, float)):
            return self._reject("issued_at", "missing/non-numeric iat")
        if iat > now + self.CLOCK_SKEW:
            return self._reject("issued_at", f"iat={iat} in the future")
        ok.append("issued_at")

        # --- 6. policy: claims acceptable for the requested action ---
        if requested_action not in self.ALLOWED_ACTIONS:
            return self._reject("action_policy",
                                f"action {requested_action!r} not authorized "
                                f"(valid attestation != authorized action)")
        ok.append("action_policy")

        return {"result": "ACCEPT", "failed_check": None,
                "note": "all gates passed", "accepted_checks": ok}


# ---------- JWKS document loader (duplicate-kid detection) ----------

class _DupDetect(dict):
    def __setitem__(self, k, v):
        if k in self:
            raise JWKSError(f"duplicate key {k!r} in JWKS document")
        super().__setitem__(k, v)


def _no_dup_object_pairs(pairs):
    d = _DupDetect()
    for k, v in pairs:
        d[k] = v
    return d


def load_jwks_document(raw: str):
    """Parse a raw JWKS JSON document with duplicate detection.

    Duplicate 'kid' entries (exact or whitespace-siblings that normalize
    to the same kid after strip()) -> JWKSError (fail closed). Returns
    {kid: (x_bytes, y_bytes)}.
    """
    doc = json.loads(raw, object_pairs_hook=_no_dup_object_pairs)
    out = {}
    for k in doc.get("keys", []):
        kid = k["kid"]
        kid_norm = kid.strip()
        if kid_norm in out:
            raise JWKSError(f"duplicate kid {kid!r} (normalized {kid_norm!r})")
        out[kid_norm] = (b64u_decode(k["x"]), b64u_decode(k["y"]))
    return out


# ---------- synthetic fixture helpers (disposable keys) ----------

def gen_key():
    priv = ec.generate_private_key(ec.SECP384R1())
    nums = priv.public_key().public_numbers()
    x = nums.x.to_bytes(48, "big")
    y = nums.y.to_bytes(48, "big")
    return priv, x, y


def sign_token(priv, header: dict, payload: dict) -> str:
    h = b64u_encode(json.dumps(header, separators=(",", ":")).encode())
    p = b64u_encode(json.dumps(payload, separators=(",", ":")).encode())
    der = priv.sign(f"{h}.{p}".encode(), ec.ECDSA(hashes.SHA384()))
    r, s = decode_dss_signature(der)
    return f"{h}.{p}.{b64u_encode(r.to_bytes(48, 'big') + s.to_bytes(48, 'big'))}"
