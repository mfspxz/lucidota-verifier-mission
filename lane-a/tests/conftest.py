"""Test fixtures: locally-minted NRAS-shaped EATs.

We cannot mint real NRAS EATs (no GPU, no NRAS API key -- and fabricating
an attestation request would be manufacturing false evidence). Instead we
mint tokens with the REAL key and algorithm (P-384 / ES384) and the
DOC-observed NRAS claim shape, signed by test keys we control. This tests
OUR verifier's logic; it does not claim to test NVIDIA's issuance.
"""
import base64
import json
import sys
import time

import pytest

sys.path.insert(0, "/home/hatch/workspace/verifier-mission/lane-a")

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from jwks import KeySet, b64u_decode
from trust_config import ClaimPolicy, TrustDomainConfig


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def jwk_from_pub(pub, kid: str) -> dict:
    nums = pub.public_numbers()
    return {
        "kty": "EC", "crv": "P-384", "kid": kid,
        "x": b64u(nums.x.to_bytes(48, "big")),
        "y": b64u(nums.y.to_bytes(48, "big")),
    }


def sign_es384(priv, signing_input: bytes) -> bytes:
    der = priv.sign(signing_input, ec.ECDSA(hashes.SHA384()))
    r, s = decode_dss_signature(der)
    return r.to_bytes(48, "big") + s.to_bytes(48, "big")


NONCE = "test-challenge-nonce-001"


def mint(priv, kid: str, payload_overrides=None, header_overrides=None,
         alg: str = "ES384", now: float = None) -> str:
    now = now if now is not None else time.time()
    payload = {
        "sub": "gpu-attestation",
        "x-nvidia-ver": "3.0",
        "iss": "https://nras.attestation.nvidia.com",
        "x-nvidia-overall-att-result": True,
        "submods": {"GPU-0": "a" * 64},
        "eat_nonce": NONCE,
        "iat": int(now),
        "exp": int(now) + 300,
    }
    if payload_overrides:
        payload.update(payload_overrides)
        for k, v in list(payload.items()):
            if v is None and k in payload_overrides:
                del payload[k]
    header = {"alg": alg, "typ": "JWT", "kid": kid}
    if header_overrides:
        header.update(header_overrides)
    h_b64 = b64u(json.dumps(header, separators=(",", ":")).encode())
    p_b64 = b64u(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    if alg == "ES384":
        sig = sign_es384(priv, signing_input)
    elif alg == "none":
        sig = b""
    else:
        sig = b"fakesig"
    return f"{h_b64}.{p_b64}.{b64u(sig)}"


@pytest.fixture()
def keypair():
    priv = ec.generate_private_key(ec.SECP384R1())
    return priv, priv.public_key()


@pytest.fixture()
def config():
    return TrustDomainConfig()


@pytest.fixture()
def keyset(keypair):
    _, pub = keypair
    jwk = jwk_from_pub(pub, "test-kid-001")
    return KeySet(fetched_at="2026-10-06T00:00:00+00:00",
                  source="test-fixture", keys={"test-kid-001": jwk})
