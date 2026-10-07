"""AttestationAdapter: the standalone trust-domain adapter facade.

Pipeline: DISCOVER (fetch JWKS) -> READ-ONLY PROBE -> receipt ->
VERIFY LOCALLY -> ADVERSARIAL TEST -> (integration later, gated on lanes E+G).

This module is deliberately NOT wired into any Exchange execution path.
It answers the five questions per verification and journals receipts for
every decision, including rejections.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Tuple

from jwks import KeySet, KeySetTransition, diff_keysets, fetch_keyset
from receipt import transition_receipt, verdict_receipt, write_receipt
from trust_config import TrustDomainConfig
from verify import AttestationVerdict, verify_eat


@dataclass
class AttestationAdapter:
    config: TrustDomainConfig
    keyset: Optional[KeySet] = None
    receipt_dir: Optional[str] = None

    # -- DISCOVER -----------------------------------------------------------
    def acquire_keyset(self) -> KeySet:
        """Read-only JWKS acquisition. Receipted."""
        ks = fetch_keyset(self.config.jwks_source)
        write_receipt("keyset-acquired", {
            "source": ks.source,
            "fetched_at": ks.fetched_at,
            "key_count": len(ks.keys),
            "kids": sorted(ks.keys),
        }, self.receipt_dir)
        self.keyset = ks
        return ks

    def load_keyset(self, keyset: KeySet) -> None:
        """Use an already-acquired snapshot (e.g. from a receipt artifact)."""
        self.keyset = keyset

    # -- rotation as explicit state transition --------------------------------
    def rotate_keyset(self, new: KeySet) -> KeySetTransition:
        if self.keyset is None:
            raise RuntimeError("no current keyset; acquire or load one first")
        t = diff_keysets(self.keyset, new)
        write_receipt("keyset-transition", transition_receipt(t), self.receipt_dir)
        self.keyset = new
        return t

    # -- VERIFY LOCALLY ------------------------------------------------------
    def verify(self, token: str, expected_nonce: str,
               now: Optional[float] = None) -> Tuple[AttestationVerdict, dict]:
        """Local verification. Returns (verdict, receipt_record)."""
        if self.keyset is None:
            raise RuntimeError("no keyset; acquire or load one first (fail closed)")
        verdict = verify_eat(token, expected_nonce, self.config, self.keyset, now=now)
        rec = write_receipt(
            f"eat-verify-{verdict.decision.lower()}",
            verdict_receipt(verdict, expected_nonce),
            self.receipt_dir,
        )
        return verdict, rec
