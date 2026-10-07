"""Trust-anchor configuration for trust domain #1 of the GENERIC verifier.

POSITIONING (Directive Amendment 2): we are the interoperability substrate
UNDERNEATH NRAS -- not a competitor to NVIDIA's stack. NRAS is a Tier S
external evidence issuer we interoperate with from underneath; we never
wrap it, never re-issue its authority. The relying-party policy authority
is OURS: our verifier decides what is trusted. NRAS provides
evidence/capability only.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import FrozenSet, Optional


@dataclass(frozen=True)
class ClaimPolicy:
    """Relying-party policy: what a *verified* EAT must claim for us to say YES.

    Signature validity is checked BEFORE policy. A signature-valid EAT whose
    claims fail policy yields POLICY_DECISION=NO -- VALID_SIGNATURE does not
    collapse into AUTHORIZED or SUPPORTED.
    """
    require_att_result_true: bool = True   # x-nvidia-overall-att-result must be true
    require_eat_nonce: bool = True         # eat_nonce must equal our challenge
    require_submods: bool = True           # per-GPU digests must be present
    max_clock_skew_seconds: int = 60       # iat/exp tolerance
    max_token_age_seconds: int = 600       # iat must not be older than this
    allowed_arch_subjects: Optional[FrozenSet[str]] = None  # None = any subject CN pattern


@dataclass(frozen=True)
class TrustDomainConfig:
    """Pinned trust anchor for one external trust domain.

    Pinning rule: allowed_algorithms is NEVER read from the token header.
    The header's `alg` is checked against this policy, not trusted by it.
    """
    trust_domain: str = "nvidia-nras"
    issuer: str = "https://nras.attestation.nvidia.com"
    jwks_source: str = "https://nras.attestation.nvidia.com/.well-known/jwks.json"
    allowed_algorithms: FrozenSet[str] = frozenset({"ES384"})  # P-384 -> ES384 only
    # Pinning: empty set + pin_mode="none" means "trust whatever the current
    # JWKS set publishes" (still fail-closed on unknown kid). "kids" or
    # "fingerprints" restricts to explicit pins.
    pin_mode: str = "none"  # "none" | "kids" | "fingerprints"
    pinned_kids: FrozenSet[str] = frozenset()
    pinned_key_fingerprints: FrozenSet[str] = frozenset()  # sha256(x||y), hex
    claim_policy: ClaimPolicy = field(default_factory=ClaimPolicy)
    # Observed x5c chain (public certs, not secrets). Recorded as evidence,
    # not as a substitute for signature verification.
    expected_chain_issuer_cn: str = "NVIDIA Attestation Service GPU Intermediate 004"

    def __post_init__(self) -> None:
        if self.pin_mode not in ("none", "kids", "fingerprints"):
            raise ValueError(f"bad pin_mode: {self.pin_mode}")
        if self.pin_mode == "kids" and not self.pinned_kids:
            raise ValueError("pin_mode=kids requires pinned_kids")
        if self.pin_mode == "fingerprints" and not self.pinned_key_fingerprints:
            raise ValueError("pin_mode=fingerprints requires pinned_key_fingerprints")
        if "none" in (a.lower() for a in self.allowed_algorithms):
            raise ValueError("alg 'none' must never be allowed")
