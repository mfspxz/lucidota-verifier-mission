"""JWKS acquisition, caching, and rotation-as-state-transition.

Offline-first: after acquisition the verifier needs NO NVIDIA round-trip.
Key-set changes are explicit KeySetTransition events (added/removed sets),
never silent. A token whose kid is not in the *current* trusted set is
rejected -- rotation never silently changes a verdict.
"""
from __future__ import annotations

import base64
import hashlib
import json
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional

from trust_config import TrustDomainConfig

USER_AGENT = "LucidotaLaneA/1.0 (research; read-only JWKS fetch)"


def b64u_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def key_fingerprint(jwk: dict) -> str:
    """sha256 over raw x||y coordinates. Public material only -- never a secret."""
    return hashlib.sha256(b64u_decode(jwk["x"]) + b64u_decode(jwk["y"])).hexdigest()


@dataclass(frozen=True)
class KeySet:
    """One immutable snapshot of the published JWKS."""
    fetched_at: str  # ISO UTC
    source: str
    keys: Dict[str, dict]  # kid -> JWK dict (public material only)

    @property
    def kids(self):
        return set(self.keys.keys())


@dataclass(frozen=True)
class KeySetTransition:
    """Explicit rotation event: old set -> new set. Receipted, never silent."""
    at: str
    added: List[str]      # kids present in new, absent in old
    removed: List[str]    # kids present in old, absent in new
    retained: List[str]
    old_count: int
    new_count: int


class JwksDocumentError(Exception):
    """The published JWKS document itself is malformed/untrustworthy."""


def fetch_keyset(source: str, timeout: int = 30) -> KeySet:
    """Read-only acquisition of the JWKS. No credential, no mutation."""
    req = urllib.request.Request(source, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if resp.status != 200:
            raise RuntimeError(f"JWKS fetch failed: HTTP {resp.status}")
        doc = json.loads(resp.read().decode("utf-8"))
    keys = {}
    seen_kids = set()
    for k in doc.get("keys", []):
        if k.get("kty") != "EC" or k.get("crv") != "P-384":
            continue  # policy: P-384 only for this trust domain; others ignored, not trusted
        kid = k.get("kid")
        if kid in seen_kids:
            # A-15: duplicate kids in the document silently last-win, letting
            # a publisher (or document tampering) shadow a kid's key material.
            # Fail closed at acquisition: the whole snapshot is untrustworthy.
            raise JwksDocumentError(
                f"duplicate kid {kid!r} in JWKS document from {source}")
        seen_kids.add(kid)
        keys[kid] = k
    return KeySet(
        fetched_at=datetime.now(timezone.utc).isoformat(),
        source=source,
        keys=keys,
    )


def diff_keysets(old: KeySet, new: KeySet) -> KeySetTransition:
    """Compute the rotation transition between two snapshots."""
    added = sorted(new.kids - old.kids)
    removed = sorted(old.kids - new.kids)
    retained = sorted(old.kids & new.kids)
    return KeySetTransition(
        at=datetime.now(timezone.utc).isoformat(),
        added=added,
        removed=removed,
        retained=retained,
        old_count=len(old.kids),
        new_count=len(new.kids),
    )


def resolve_key(keyset: KeySet, kid: str, config: TrustDomainConfig) -> dict:
    """Resolve kid to a trusted JWK or raise KeyResolutionError.

    Fail closed: unknown kid, unpinned kid (when pinning), or non-P-384 key
    all reject. No fallback, no "closest match".
    """
    jwk = keyset.keys.get(kid)
    if jwk is None:
        raise KeyResolutionError(f"unknown kid: {kid}")
    if config.pin_mode == "kids" and kid not in config.pinned_kids:
        raise KeyResolutionError(f"kid not pinned: {kid}")
    if config.pin_mode == "fingerprints":
        fp = key_fingerprint(jwk)
        if fp not in config.pinned_key_fingerprints:
            raise KeyResolutionError(f"key fingerprint not pinned: {kid}")
    return jwk


class KeyResolutionError(Exception):
    pass
