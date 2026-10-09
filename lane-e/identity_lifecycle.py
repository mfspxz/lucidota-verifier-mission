# identity_lifecycle.py — Identity LIFECYCLE organelle (LANE E, standalone).
#
# AMENDMENT 4 (Zackary, 2026-10-06 — THE identity law, non-negotiable):
#   "Authorization? Zero trust always and ident for people is done with foss
#    full encrypted things that do NOT need to give your KYC or ID or
#    private info to a fucking bank or govt."
#
# CANONICAL LAWS (same machine, L1-L4):
#   L1: Names don't create provenance.
#   L2: Assertions don't create evidence.
#   L3: Observation doesn't create authority.
#   L4: A verifier that cannot reject is not a verifier.
#
# IDENTITY DOCTRINE (from lane-g/identity-doctrine.md + Amendment-4
# direction, ledger seq=amendment-4-direction, 2026-10-07), enforced as CODE:
#   ID-03 identity_root LABELS at establishment (three, distinct):
#     oidc-email — INSTITUTIONAL class (permitted, distinctly labeled)
#     did:key    — SELF_SOVEREIGN class (purely cryptographic, no registry,
#                  no KYC, offline-generable)
#     did:jwk    — SELF_SOVEREIGN class
#   ID-04 no root-blindness: did:key/did:jwk traverse a DEDICATED
#   verification path; forbidden roots die at the GATE (gate_root) and
#   never enter verification.
#   FORBIDDEN roots (REJECTED at gate, receipted): government ID
#   verification, bank-KYC / any KYC flow, phone-number-as-identity
#   (carrier KYC), info-harvesting IdPs, did:web, did:ion (registry /
#   anchoring infra = someone else's authority). A bank or government
#   ASSERTING identity is THEIR assertion, not our evidence (L2).
#   Device binding: FIDO2/passkeys, TOTP, USB keys (device-possession
#                   evidence; never identity by themselves, L2/L3).
#   Delegation:     macaroon/biscuit-style attenuable capability tokens.
#                   Caveats only narrow; attenuation escape is REJECTED.
#   Vouching:       web-of-trust over Zackary's entity graph — relationship
#                   evidence, never institutional attestation. Vouchers are
#                   pre-registered self-sovereign DIDs; an outsider has no
#                   path in except through pre-registration.
#
# LIFECYCLE: birth -> issuance -> rotation -> revocation -> expiry ->
#            compromise -> recovery -> delegation -> termination.
#            Every transition emits a receipt and obeys the triple split:
#            CLAIMED (caller input, untrusted) / ESTABLISHED (module-derived,
#            only from verified proofs) / never authorized by this module.
#
# NEGATIVE CAPABILITY (same as Lane A): NO code path in this module emits
# an authorized verdict. Delegations that verify are SUPPORTED, never
# authorized. Policy is a separate stage. Enforced by construction (the
# receipt builder hardcodes the not-evaluated decision) and by the
# battery's negative-capability test (source scan + every receipt).
#
# SUBSTRATE LOOP: every transition runs observe -> record -> relate ->
# calculate -> decide; every check is tagged with node + laws; the loop
# arrows stay inspectable in the receipt (lane-e/verifier.py convention).
#
# STANDALONE: no Exchange integration (gated separately). Receipts share
# lane-e/receipts/ with the attestation verifier (same machine-local HMAC
# key), prefixed "id-".

import base64
import hashlib
import json
import os
import sys
import time
import uuid
from dataclasses import dataclass, field

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import es384
from verifier import (_finalize_receipt, mint_rejection_receipt,
                      verify_receipt, LAWS, _b64u_encode, _b64u_decode)

TRUST_DOMAIN = "identity-lifecycle"
ADAPTER = "identity-lifecycle"

# ---------------------------------------------------------------- identity roots

# AMENDMENT-4 DIRECTION (ledger seq=amendment-4-direction, 2026-10-07 —
# delegated by Zackary Camoran: "Donwhatever").
#   ID-03: identity_root is LABELED at establishment. Three distinct labels:
#     "oidc-email" — INSTITUTIONAL class (permitted, distinctly labeled)
#     "did:key"    — SELF_SOVEREIGN class
#     "did:jwk"    — SELF_SOVEREIGN class
#   Policy distinguishes institutional from self-sovereign roots.
#   ID-04: did:key/did:jwk traverse a DEDICATED verification path that
#   cannot be confused with forbidden-root paths. Forbidden roots are
#   REJECTED AT THE GATE and never enter verification.
IDENTITY_ROOT_LABELS = ("oidc-email", "did:key", "did:jwk")
SELF_SOVEREIGN_ROOTS = ("did:key", "did:jwk")
INSTITUTIONAL_ROOTS = ("oidc-email",)
ROOT_CLASSES = {"oidc-email": "institutional",
               "did:key": "self-sovereign",
               "did:jwk": "self-sovereign"}

ALLOWED_ROOTS = SELF_SOVEREIGN_ROOTS  # legacy alias; use the labeled sets

# Forbidden roots (Amendment 4 hard law, ledger seq 361/362): government ID,
# bank-KYC / any KYC flow, phone-number-as-identity, info-harvesting IdPs,
# did:web, did:ion. Rejected at the GATE (gate_root), never enter the
# verification path. NOTE: "oidc"/"email"/"@" are NOT markers here — the
# oidc-email label is a permitted institutional root (ID-03); marker
# scanning them would false-positive the permitted label.
FORBIDDEN_ROOT_MARKERS = (
    "kyc", "bank", "govt", "government", "passport", "driver",
    "license", "national-id", "ssn", "sin", "aadhaar",
    "phone", "tel:", "carrier", "sim", "sms-otp",
)

# DID-method kinds that are structurally forbidden (registry/anchoring
# infra or carrier KYC = someone else's authority). classify_did kinds
# "did:web", "did:ion", "phone", "other" can never be labeled.
FORBIDDEN_DID_KINDS = ("did:web", "did:ion", "phone", "other")

ALLOWED_BINDING_TYPES = ("fido2", "passkey", "totp", "usb-key")

MAX_DELEGATION_TTL = 30 * 86400  # capability tokens are bounded, always
VOUCH_WINDOW = 24 * 3600         # vouch freshness window


class _LCReject(Exception):
    def __init__(self, stage, detail, laws=(4,), node="observe"):
        super().__init__(f"{stage}: {detail}")
        self.stage = stage
        self.detail = detail
        self.laws = tuple(laws)
        self.node = node


# ---------------------------------------------------------------- base58 (did:key multibase)

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58_encode(b: bytes) -> str:
    n = int.from_bytes(b, "big")
    s = ""
    while n:
        n, r = divmod(n, 58)
        s = _B58[r] + s
    pad = len(b) - len(b.lstrip(b"\x00"))
    return "1" * pad + (s or "")


def _b58_decode(s: str) -> bytes:
    n = 0
    for ch in s:
        n = n * 58 + _B58.index(ch)
    full = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + full


# ---------------------------------------------------------------- did:key / did:jwk

# did:key multicodec prefix for secp384r1 (0x1202 as unsigned varint).
_DIDKEY_P384_PREFIX = b"\x82\x24"


def _compressed(x: int, y: int) -> bytes:
    return (b"\x02" if y % 2 == 0 else b"\x03") + x.to_bytes(48, "big")


def _decompress(comp: bytes):
    if len(comp) != 49 or comp[0] not in (2, 3):
        raise _LCReject("ROOT_FORMAT", "bad compressed P-384 point",
                        (1,), "observe")
    x = int.from_bytes(comp[1:], "big")
    if not (0 <= x < es384.P):
        raise _LCReject("ROOT_FORMAT", "x out of field range", (1,),
                        "observe")
    y2 = (pow(x, 3, es384.P) + es384.A * x + es384.B) % es384.P
    # P-384 p % 4 == 3 -> sqrt via pow(y2, (p+1)/4).
    y = pow(y2, (es384.P + 1) // 4, es384.P)
    if (y * y) % es384.P != y2:
        raise _LCReject("ROOT_FORMAT", "x not on P-384 curve", (1,),
                        "observe")
    if (y % 2 == 0) != (comp[0] == 2):
        y = es384.P - y
    return x, y


def did_key_from_pub(x: int, y: int) -> str:
    return "did:key:z" + _b58_encode(_DIDKEY_P384_PREFIX + _compressed(x, y))


def parse_did_key(did: str):
    """did:key:z... -> (x, y). Full structural validation (L1)."""
    if not did.startswith("did:key:z"):
        raise _LCReject("ROOT_FORMAT",
                        f"not a did:key multibase string: {did[:24]!r}...",
                        (1,), "observe")
    try:
        raw = _b58_decode(did[len("did:key:z"):])
    except Exception as e:
        raise _LCReject("ROOT_FORMAT", f"base58 decode failed: {e}", (1,),
                        "observe")
    if not raw.startswith(_DIDKEY_P384_PREFIX):
        raise _LCReject("ROOT_FORMAT",
                        "multicodec prefix != secp384r1 (0x1202); "
                        "this module only mints P-384 did:key roots", (1,),
                        "observe")
    return _decompress(raw[len(_DIDKEY_P384_PREFIX):])


def did_jwk_from_pub(x: int, y: int) -> str:
    jwk = {"kty": "EC", "crv": "P-384",
           "x": _b64u_encode(x.to_bytes(48, "big")),
           "y": _b64u_encode(y.to_bytes(48, "big"))}
    return "did:jwk:" + _b64u_encode(
        json.dumps(jwk, separators=(",", ":"), sort_keys=True).encode())


def parse_did_jwk(did: str):
    if not did.startswith("did:jwk:"):
        raise _LCReject("ROOT_FORMAT", "not a did:jwk string", (1,),
                        "observe")
    try:
        jwk = json.loads(_b64u_decode(did[len("did:jwk"):]).decode())
    except Exception as e:
        raise _LCReject("ROOT_FORMAT", f"did:jwk payload undecodable: {e}",
                        (1,), "observe")
    if not isinstance(jwk, dict) or jwk.get("kty") != "EC" \
            or jwk.get("crv") != "P-384":
        raise _LCReject("ROOT_FORMAT",
                        "did:jwk must embed an EC P-384 JWK", (1,), "observe")
    try:
        x = int.from_bytes(_b64u_decode(jwk["x"]), "big")
        y = int.from_bytes(_b64u_decode(jwk["y"]), "big")
    except Exception as e:
        raise _LCReject("ROOT_FORMAT", f"did:jwk coordinates bad: {e}",
                        (1,), "observe")
    if not (0 <= x < es384.P and 0 <= y < es384.P
            and es384.on_curve(x, y)):
        raise _LCReject("ROOT_FORMAT",
                        "did:jwk coordinates not a P-384 point", (1,),
                        "observe")
    return x, y


def classify_did(did: str):
    """Root-kind classification. Anything not did:key/did:jwk is a
    forbidden root (Amendment 4)."""
    d = (did or "").strip()
    if d.startswith("did:key:"):
        return "did:key"
    if d.startswith("did:jwk:"):
        return "did:jwk"
    if d.startswith("did:web:"):
        return "did:web"
    if d.startswith("did:ion:"):
        return "did:ion"
    if d.startswith("tel:") or d.startswith("did:tel:"):
        return "phone"
    if d.startswith("+") and d[1:2].isdigit():
        return "phone"
    if "@" in d:
        return "email"
    return "other"


def gate_root(did: str, identity_root: str, claimed_extra=""):
    """THE GATE (ID-04). Classifies the root claim and returns the labeled
    kind + root class. Forbidden roots are REJECTED HERE — they never enter
    the verification path. Unlabeled roots are rejected (ID-03: the label
    is mandatory at establishment).

    Returns (label, kind, root_class). Raises _LCReject on any refusal.
    Laws: L1 (names don't create provenance — the label must match the
    structural kind), L4 (a verifier that cannot reject is not a verifier).
    """
    kind = classify_did(did)
    # ID-04: structurally forbidden kinds die at the gate (ROOT_FORMAT) —
    # they can never be labeled, so this check comes before the label
    # check. Forbidden roots never enter the verification path.
    if kind in FORBIDDEN_DID_KINDS:
        detail = (f"identity root kind {kind!r} FORBIDDEN by Amendment 4")
        if kind in ("did:web", "did:ion"):
            detail += " — registry/anchoring infra is someone else's authority"
        raise _LCReject("ROOT_FORMAT", detail, (1, 4), "observe")
    # ID-03: the label is mandatory and must be one of the three.
    if not identity_root or identity_root not in IDENTITY_ROOT_LABELS:
        raise _LCReject(
            "ROOT_POLICY",
            f"identity_root={identity_root!r} unlabeled or unknown: "
            f"establishment requires one of {IDENTITY_ROOT_LABELS} "
            f"(ID-03: label at establishment)", (1, 4), "relate")
    # ID-03: the label must match the structural kind. A did:key string
    # labeled "oidc-email" (or vice versa) is root-blindness by another
    # name — rejected.
    expected_kind = {"did:key": "did:key", "did:jwk": "did:jwk",
                     "oidc-email": "email"}[identity_root]
    if kind != expected_kind:
        raise _LCReject(
            "ROOT_POLICY",
            f"label/kind mismatch: label={identity_root!r} requires kind "
            f"{expected_kind!r}, got kind {kind!r} (ID-03/ID-04: no "
            f"root-blindness)", (1, 4), "relate")
    # Marker scan on the human-supplied label + extra (defense in depth;
    # the did string itself is covered structurally by classify_did).
    blob = f"{identity_root}\n{claimed_extra}".lower()
    for marker in FORBIDDEN_ROOT_MARKERS:
        if marker in blob:
            raise _LCReject(
                "ROOT_POLICY",
                f"forbidden identity-root marker {marker!r} in root claim "
                f"(Amendment 4: no KYC/bank/govt/phone roots; an "
                f"institution asserting identity is THEIR assertion, "
                f"not our evidence — L2)", (1, 2, 4), "relate")
    return identity_root, kind, ROOT_CLASSES[identity_root]


def verify_self_sovereign_root(did: str, kind: str):
    """DEDICATED VERIFICATION PATH (ID-04). Only did:key/did:jwk enter.
    Any other kind raises — root-blindness is structurally impossible:
    the gate rejects forbidden roots before they arrive, and this path
    refuses them itself as defense-in-depth. Returns (x, y)."""
    if kind == "did:key":
        return parse_did_key(did)
    if kind == "did:jwk":
        return parse_did_jwk(did)
    raise _LCReject(
        "ROOT_PATH",
        f"self-sovereign verification path given kind {kind!r}: "
        f"refused (ID-04: forbidden roots never enter this path)", (1, 4),
        "observe")


def check_root_policy(did: str, identity_root: str, claimed_extra=""):
    """Amendment 4 as code (legacy entry point; delegates to the gate).
    REJECTS: unlabeled roots, non-self-sovereign DID methods, label/kind
    mismatches, KYC/bank/govt/phone markers. (L1, L2, L4)"""
    gate_root(did, identity_root, claimed_extra)


# ---------------------------------------------------------------- key helpers

def key_fingerprint(x: int, y: int) -> str:
    return "k-" + hashlib.sha256(_compressed(x, y)).hexdigest()[:16]


def _require_on_curve(x, y, what):
    if not (isinstance(x, int) and isinstance(y, int)
            and 0 <= x < es384.P and 0 <= y < es384.P
            and es384.on_curve(x, y)):
        raise _LCReject("KEY_VALID", f"{what}: not a valid P-384 point",
                        (1,), "record")


# Canonical lifecycle statements (what proofs sign). Domain-separated.
def _stmt_birth(did): return b"IDENTITY-BIRTH\x00" + did.encode()
def _stmt_issue(did, fp, dev): return (b"KEY-ISSUE\x00" + did.encode()
                                       + b"\x00" + fp.encode()
                                       + b"\x00" + dev.encode())
def _stmt_rotate(did, old_kid, new_fp): return (b"IDENTITY-ROTATE\x00"
                                                + did.encode() + b"\x00old:"
                                                + old_kid.encode()
                                                + b"\x00new:" + new_fp.encode())
def _stmt_revoke(did, kid): return (b"KEY-REVOKE\x00" + did.encode()
                                   + b"\x00" + kid.encode())
def _stmt_compromise(did, kid): return (b"KEY-COMPROMISE\x00" + did.encode()
                                       + b"\x00" + kid.encode())
def _stmt_recover(did, new_fp): return (b"KEY-RECOVER\x00" + did.encode()
                                       + b"\x00new:" + new_fp.encode())
def _stmt_terminate(did): return b"IDENTITY-TERMINATE\x00" + did.encode()
def _stmt_path_reg(did, path_id): return (b"RECOVERY-PATH-REGISTER\x00"
                                         + did.encode() + b"\x00"
                                         + path_id.encode())
def _stmt_vouch(voucher_did, for_did, new_fp, ts):
    return (b"VOUCH\x00" + voucher_did.encode() + b"\x00" + for_did.encode()
            + b"\x00new:" + new_fp.encode() + b"\x00ts:" + str(ts).encode())
def _stmt_delegation(payload_canonical: bytes):
    return b"DELEGATION\x00" + payload_canonical


def _path_params_summary(path) -> dict:
    """Redacted summary of recovery-path params for the claimed log:
    structure without key material."""
    if path.kind == "vouch-quorum":
        return {"vouchers": len(path.params.get("vouchers", [])),
                "threshold": path.params.get("threshold")}
    if path.kind == "recovery-key":
        return {"key_fp": key_fingerprint(path.params["x"],
                                          path.params["y"])}
    return {"device_id": path.params.get("device_id")}


# ---------------------------------------------------------------- records

KEY_STATUSES = ("CURRENT", "SECONDARY", "ROTATED", "REVOKED", "COMPROMISED")
ID_STATUSES = ("ACTIVE", "COMPROMISED", "TERMINATED")
DEL_STATUSES = ("ACTIVE", "TAINTED", "REVOKED", "EXPIRED", "INVALIDATED")


@dataclass
class DeviceBinding:
    device_id: str
    binding_type: str          # fido2 | passkey | totp | usb-key
    tainted: bool = False


@dataclass
class KeySlot:
    kid: str
    x: int
    y: int
    status: str                # KEY_STATUSES
    device: DeviceBinding = None
    issued_ts: float = 0.0
    retired_ts: float = 0.0


@dataclass
class RecoveryPath:
    path_id: str
    kind: str                  # "recovery-key" | "vouch-quorum" | "device"
    # recovery-key: {"x": int, "y": int, "did": str}
    # vouch-quorum: {"vouchers": [{"did": str, "x": int, "y": int}],
    #                "threshold": int}
    # device: {"device_id": str}
    params: dict = field(default_factory=dict)
    registered_ts: float = 0.0


@dataclass
class DelegationRecord:
    del_id: str
    issuer_did: str
    issuer_kid: str
    subject_did: str
    caveats: dict = field(default_factory=dict)
    parent_id: str = None
    chain: list = field(default_factory=list)   # ancestor del_ids, root-first
    issued_ts: float = 0.0
    status: str = "ACTIVE"


@dataclass
class IdentityRecord:
    did: str
    identity_root: str         # "did:key" | "did:jwk" — labeled at birth
    status: str = "ACTIVE"
    keys: dict = field(default_factory=dict)        # kid -> KeySlot
    current_kid: str = ""
    recovery_paths: dict = field(default_factory=dict)  # path_id -> path
    delegations: dict = field(default_factory=dict)     # del_id -> record
    events: list = field(default_factory=list)          # receipt ids
    born_ts: float = 0.0


@dataclass
class IdentityEvidence:
    # CLAIM TRIPLE SPLIT — never collapsed. `authorized` is ALWAYS the
    # negative-capability note: this module establishes, never authorizes.
    claimed: dict = field(default_factory=dict)
    established: dict = field(default_factory=dict)
    authorized: dict = field(default_factory=lambda: {
        "decision": "NOT_EVALUATED",
        "basis": ("negative capability: this module establishes lifecycle "
                  "facts; it never authorizes. Authorization is a separate "
                  "policy stage. A SUPPORTED delegation is not an "
                  "AUTHORIZED action."),
        "action": None})


# ---------------------------------------------------------------- the registry

class IdentityRegistry:
    """The lifecycle machine. Every transition: staged pipeline, receipt,
    triple split. Fail closed."""

    def __init__(self):
        self.identities = {}

    # -- receipt plumbing ------------------------------------------------

    def _finish(self, transition, did, checks, loop, claimed, established,
                sig_v, att_v, sup_v, now):
        evidence = IdentityEvidence(claimed=dict(claimed),
                                    established=established)
        receipt = {
            "receipt_id": "id-" + uuid.uuid4().hex[:12],
            "ts": now,
            "trust_domain": TRUST_DOMAIN,
            "adapter": ADAPTER,
            "transition": transition,
            "identity_did": did,
            "sig_verdict": sig_v,
            "attest_verdict": att_v,
            "supported_verdict": sup_v,
            # NEGATIVE CAPABILITY: hardcoded. No parameter, no code path
            # can emit an authorized verdict from this module.
            "authz_verdict": "NOT_EVALUATED",
            "claimed": {"value": evidence.claimed,
                        "note": "UNTRUSTED caller input. Recorded verbatim; "
                                "never consulted by establishment. (L3)"},
            "established": established,
            "authorized": evidence.authorized,
            "loop": loop,
            "checks": checks,
            "laws": [{"id": i, "statement": LAWS[i]} for i in (1, 2, 3, 4)],
        }
        _finalize_receipt(receipt)
        ident = self.identities.get(did)
        if ident is not None:
            ident.events.append(receipt["receipt_id"])
        return receipt, evidence

    # -- internal guards -------------------------------------------------

    def _get(self, did):
        ident = self.identities.get(did)
        if ident is None:
            raise _LCReject("IDENTITY", f"unknown identity {did[:32]!r}...",
                            (4,), "observe")
        return ident

    def _require_live(self, ident):
        if ident.status == "TERMINATED":
            raise _LCReject("IDENTITY",
                            "identity TERMINATED: terminal state, "
                            "no further transitions (fail closed)",
                            (4,), "observe")

    def _current_key(self, ident):
        slot = ident.keys.get(ident.current_kid)
        if slot is None or slot.status != "CURRENT":
            raise _LCReject("KEY_STATE", "no CURRENT key (identity cannot "
                            "speak for itself right now)", (4,), "relate")
        return slot

    def _verify_sig(self, x, y, stmt, sig, stage, what):
        if not isinstance(sig, (bytes, bytearray)) or not sig:
            raise _LCReject(stage, f"{what}: missing signature bytes",
                            (2, 4), "record")
        if not es384.es384_verify(x, y, stmt, bytes(sig)):
            raise _LCReject(stage, f"{what}: signature invalid "
                            f"(proof does not verify — stays CLAIMED)",
                            (1, 2), "record")

    # -- BIRTH -----------------------------------------------------------

    def birth(self, did, identity_root, pub_x=None, pub_y=None,
              proof_sig=None, device_id="", binding_type="fido2",
              claimed_extra="", now=None):
        """BIRTH: an identity root comes into being, LABELED at
        establishment (ID-03). Two classes:

        SELF_SOVEREIGN (did:key / did:jwk): ESTABLISHED only on (a) gate
          pass, (b) dedicated-path structural parse, (c) uniqueness,
          (d) proof-of-possession signature by the claimed key.
        INSTITUTIONAL (oidc-email): labeled distinctly at establishment;
          no cryptographic proof-of-possession is possible, so the
          establishment records ROOT_LABELED_INSTITUTIONAL — the root is
          tracked, never self-sovereign. Cryptographic transitions fail
          closed (no CURRENT key)."""
        now = time.time() if now is None else now
        claimed = {"did": did, "identity_root": identity_root,
                   "binding_type": binding_type,
                   "claimed_extra": claimed_extra}
        checks, loop = [], {}

        def check(stage, node, ok, detail, laws):
            checks.append({"stage": stage, "node": node,
                           "verdict": "PASS" if ok else "FAIL",
                           "detail": detail, "laws": list(laws)})
            return ok

        def fail(stage, node, detail, laws, att_v="INVALID_ATTESTATION"):
            check(stage, node, False, detail, laws)
            loop["decide"] = f"DENY: {stage} failed ({detail})"
            return self._finish("BIRTH", did, checks, loop, claimed, {},
                                "INVALID_SIGNATURE", att_v, "NOT_EVALUATED",
                                now)

        # OBSERVE: structural
        try:
            kind = classify_did(did)
            check("STRUCTURAL", "observe", True,
                  f"did parses; kind={kind}", (2,))
            loop["observe"] = f"birth request observed for did kind {kind}"
        except _LCReject as r:
            return fail(r.stage, r.node, r.detail, r.laws)

        # THE GATE (ID-04): forbidden/unlabeled/mismatched roots die here,
        # never entering verification. Returns the labeled kind + class.
        try:
            label, kind, root_class = gate_root(did, identity_root,
                                                claimed_extra)
            check("ROOT_GATE", "observe", True,
                  f"gate passed: label={label}, kind={kind}, "
                  f"class={root_class} (ID-03/ID-04)", (1, 4))
        except _LCReject as r:
            return fail(r.stage, r.node, r.detail, r.laws)

        # RECORD: uniqueness (L4 — the registry is ours; we decide it)
        if did in self.identities:
            return fail("UNIQUENESS", "record",
                        "did already registered (no double birth)", (4,))
        check("UNIQUENESS", "record", True, "did not previously registered",
              (4,))

        # ---- INSTITUTIONAL path (oidc-email): labeled, tracked, never
        # ---- self-sovereign. No key, no possession proof possible.
        if root_class == "institutional":
            ident = IdentityRecord(did=did, identity_root=label,
                                   born_ts=now)
            self.identities[did] = ident
            established = {
                "establishes": ["ROOT_LABELED_INSTITUTIONAL"],
                "did": did, "identity_root": label,
                "root_class": "institutional",
                "status": "ACTIVE",
                "note": ("institutional root: labeled at establishment "
                         "(ID-03); carries no self-sovereign authority; "
                         "cryptographic transitions fail closed (no key)"),
            }
            loop["decide"] = ("ESTABLISHED: institutional identity root "
                              "labeled; tracked, not self-sovereign")
            check("ESTABLISH", "decide", True,
                  "institutional root labeled and recorded", (4,))
            return self._finish("BIRTH", did, checks, loop, claimed,
                                established, "VALID_SIGNATURE",
                                "VALID_ATTESTATION", "SUPPORTED", now)

        # ---- SELF_SOVEREIGN path: the DEDICATED verification path
        # ---- (ID-04). Forbidden roots cannot reach here (gate), and the
        # ---- path refuses them itself as defense-in-depth.
        try:
            bx, by = verify_self_sovereign_root(did, kind)
            check("ROOT_FORMAT", "observe", True,
                  f"root form {kind} valid via dedicated path "
                  f"(self-sovereign)", (1,))
            loop["relate"] = "root bound to self-sovereign policy"
        except _LCReject as r:
            return fail(r.stage, r.node, r.detail, r.laws)

        # RECORD: the did must actually name THIS key (L1: the name must be
        # the key, not a label stuck on a key)
        _require_on_curve(pub_x, pub_y, "birth key")
        if (pub_x, pub_y) != (bx, by):
            return fail("KEY_BINDING", "record",
                        "did does not name the presented public key "
                        "(a name that isn't the key is not provenance — L1)",
                        (1,))
        check("KEY_BINDING", "record", True,
              "did names exactly the presented key", (1,))

        # RECORD: proof of possession — without it the birth stays CLAIMED
        try:
            self._verify_sig(pub_x, pub_y, _stmt_birth(did), proof_sig,
                             "POSSESSION", "birth proof-of-possession")
        except _LCReject as r:
            check(r.stage, r.node, False, r.detail, r.laws)
            loop["decide"] = ("DENY: birth without proof-of-possession "
                              "stays CLAIMED (L2)")
            return self._finish("BIRTH", did, checks, loop, claimed, {},
                                "INVALID_SIGNATURE", "CLAIMED_ONLY",
                                "NOT_EVALUATED", now)
        check("POSSESSION", "record", True,
              "proof-of-possession verifies under the birth key", (1, 2))

        # RELATE: device binding type allowlist
        if binding_type not in ALLOWED_BINDING_TYPES:
            return fail("DEVICE_BINDING", "relate",
                        f"binding_type={binding_type!r} not in "
                        f"{ALLOWED_BINDING_TYPES} (FIDO2/passkeys, TOTP, "
                        f"USB keys only)", (1, 4))
        check("DEVICE_BINDING", "relate", True,
              f"device binding {binding_type} allowed "
              f"(possession evidence, not identity — L2/L3)", (2, 3))

        # DECIDE: establish
        kid = key_fingerprint(pub_x, pub_y)
        ident = IdentityRecord(did=did, identity_root=label, born_ts=now,
                               current_kid=kid)
        ident.keys[kid] = KeySlot(
            kid=kid, x=pub_x, y=pub_y, status="CURRENT", issued_ts=now,
            device=DeviceBinding(device_id=device_id or kid,
                                 binding_type=binding_type))
        self.identities[did] = ident
        established = {
            "establishes": ["ROOT_SELF_SOVEREIGN", "POSSESSION_PROVEN",
                            "KEY_CURRENT"],
            "did": did, "identity_root": label,
            "root_class": "self-sovereign", "kid": kid,
            "status": "ACTIVE",
        }
        loop["decide"] = ("ESTABLISHED: self-sovereign identity born; "
                          "primary key CURRENT")
        check("ESTABLISH", "decide", True,
              "identity record created; birth ESTABLISHED", (4,))
        return self._finish("BIRTH", did, checks, loop, claimed, established,
                            "VALID_SIGNATURE", "VALID_ATTESTATION",
                            "SUPPORTED", now)

    # -- RECOVERY PATH REGISTRATION --------------------------------------

    def register_recovery_path(self, did, path: RecoveryPath, proof_sig,
                               now=None):
        """A recovery path must be PRE-REGISTERED with proof by the current
        key. Recovery later is impossible without it (no self-assertion)."""
        now = time.time() if now is None else now
        claimed = {"did": did, "path_id": path.path_id, "kind": path.kind,
                   # key material is redacted from the claimed log
                   "params_summary": _path_params_summary(path)}
        checks, loop = [], {}

        def check(stage, node, ok, detail, laws):
            checks.append({"stage": stage, "node": node,
                           "verdict": "PASS" if ok else "FAIL",
                           "detail": detail, "laws": list(laws)})
            return ok

        try:
            ident = self._get(did)
            check("IDENTITY", "observe", True, "identity known", (4,))
            self._require_live(ident)
            check("IDENTITY_ACTIVE", "observe", True,
                  f"status={ident.status}", (4,))
            if path.path_id in ident.recovery_paths:
                raise _LCReject("PATH_STATE", "recovery path already "
                                "registered (no silent overwrite)", (4,),
                                "record")
            check("PATH_STATE", "record", True, "path_id fresh", (4,))
            if path.kind not in ("recovery-key", "vouch-quorum", "device"):
                raise _LCReject("PATH_KIND",
                                f"unknown recovery kind {path.kind!r}", (4,),
                                "relate")
            check("PATH_KIND", "relate", True, f"kind={path.kind}", (4,))
            # vouch-quorum params: vouchers must be self-sovereign DIDs
            # (relationship evidence, never institutional attestation).
            if path.kind == "vouch-quorum":
                vouchers = path.params.get("vouchers", [])
                thr = path.params.get("threshold", 0)
                if not (isinstance(vouchers, list) and vouchers
                        and 0 < thr <= len(vouchers)):
                    raise _LCReject("PATH_PARAMS",
                                    "vouch-quorum needs vouchers[] and "
                                    "0 < threshold <= len(vouchers)", (4,),
                                    "relate")
                for v in vouchers:
                    vk = classify_did(v.get("did", ""))
                    if vk not in ALLOWED_ROOTS:
                        raise _LCReject(
                            "PATH_PARAMS",
                            f"voucher did kind {vk!r} forbidden: vouchers "
                            f"must be self-sovereign (Amendment 4)", (1, 4),
                            "relate")
                    _require_on_curve(v["x"], v["y"], "voucher key")
                check("PATH_PARAMS", "relate", True,
                      f"{len(vouchers)} self-sovereign vouchers, "
                      f"threshold={thr}", (1, 4))
            if path.kind == "recovery-key":
                rx, ry = path.params.get("x"), path.params.get("y")
                _require_on_curve(rx, ry, "recovery key")
                rfp = key_fingerprint(rx, ry)
                if rfp in ident.keys:
                    raise _LCReject("PATH_PARAMS",
                                    "recovery key must differ from "
                                    "identity keys (separation)", (4,),
                                    "relate")
                check("PATH_PARAMS", "relate", True,
                      "recovery key distinct and on-curve", (4,))
            # RELATE: registration is spoken by the CURRENT key
            cur = self._current_key(ident)
            self._verify_sig(cur.x, cur.y, _stmt_path_reg(did, path.path_id),
                             proof_sig, "REGISTRATION_PROOF",
                             "recovery-path registration proof")
            check("REGISTRATION_PROOF", "relate", True,
                  "registration signed by CURRENT key", (1, 2))
            path.registered_ts = now
            ident.recovery_paths[path.path_id] = path
            established = {"establishes": ["RECOVERY_PATH_REGISTERED"],
                           "path_id": path.path_id, "kind": path.kind}
            loop.update({
                "observe": "registration request observed",
                "relate": "path bound to identity by current-key proof",
                "decide": "ESTABLISHED: recovery path pre-registered"})
            check("ESTABLISH", "decide", True, "path registered", (4,))
            return self._finish("PATH_REGISTER", did, checks, loop, claimed,
                                established, "VALID_SIGNATURE",
                                "VALID_ATTESTATION", "SUPPORTED", now)
        except _LCReject as r:
            check(r.stage, r.node, False, r.detail, r.laws)
            loop["decide"] = f"DENY: {r.stage} failed"
            return self._finish("PATH_REGISTER", did, checks, loop, claimed,
                                {}, "INVALID_SIGNATURE",
                                "INVALID_ATTESTATION", "NOT_EVALUATED", now)

    # -- KEY ISSUANCE (device-bound secondary keys) ----------------------

    def issue_key(self, did, pub_x, pub_y, device_id, binding_type,
                  proof_sig, now=None):
        now = time.time() if now is None else now
        claimed = {"did": did, "binding_type": binding_type,
                   "device_id": device_id}
        checks, loop = [], {}

        def check(stage, node, ok, detail, laws):
            checks.append({"stage": stage, "node": node,
                           "verdict": "PASS" if ok else "FAIL",
                           "detail": detail, "laws": list(laws)})
            return ok

        try:
            ident = self._get(did)
            self._require_live(ident)
            check("IDENTITY_ACTIVE", "observe", True,
                  f"status={ident.status}", (4,))
            _require_on_curve(pub_x, pub_y, "issued key")
            fp = key_fingerprint(pub_x, pub_y)
            if fp in ident.keys:
                raise _LCReject("KEY_STATE", "key already known "
                                "(revoke/rotate, don't re-issue)", (4,),
                                "record")
            check("KEY_VALID", "record", True, "new key on-curve, fresh",
                  (1, 4))
            if binding_type not in ALLOWED_BINDING_TYPES:
                raise _LCReject("DEVICE_BINDING",
                                f"binding_type={binding_type!r} not in "
                                f"{ALLOWED_BINDING_TYPES}", (1, 4), "relate")
            check("DEVICE_BINDING", "relate", True,
                  f"{binding_type} device binding recorded", (2, 3))
            cur = self._current_key(ident)
            self._verify_sig(cur.x, cur.y, _stmt_issue(did, fp, device_id),
                             proof_sig, "ISSUANCE_PROOF",
                             "key-issuance proof")
            check("ISSUANCE_PROOF", "relate", True,
                  "issuance spoken by CURRENT key", (1, 2))
            ident.keys[fp] = KeySlot(kid=fp, x=pub_x, y=pub_y,
                                    status="SECONDARY", issued_ts=now,
                                    device=DeviceBinding(
                                        device_id=device_id,
                                        binding_type=binding_type))
            established = {"establishes": ["KEY_BOUND_TO_DEVICE"],
                           "kid": fp, "binding_type": binding_type}
            loop["decide"] = "ESTABLISHED: device-bound secondary key issued"
            check("ESTABLISH", "decide", True, "key issued", (4,))
            return self._finish("KEY_ISSUE", did, checks, loop, claimed,
                                established, "VALID_SIGNATURE",
                                "VALID_ATTESTATION", "SUPPORTED", now)
        except _LCReject as r:
            check(r.stage, r.node, False, r.detail, r.laws)
            loop["decide"] = f"DENY: {r.stage} failed"
            return self._finish("KEY_ISSUE", did, checks, loop, claimed,
                                {}, "INVALID_SIGNATURE",
                                "INVALID_ATTESTATION", "NOT_EVALUATED", now)

    # -- ROTATION --------------------------------------------------------

    def rotate(self, did, new_x, new_y, rotation_proof_sig, now=None):
        """ROTATION: CLAIMED until the rotation proof verifies against the
        PRIOR key. A rotation 'signed' by the new key (or unsigned) is not
        a rotation — it stays CLAIMED and is REJECTED."""
        now = time.time() if now is None else now
        claimed = {"did": did}
        checks, loop = [], {}

        def check(stage, node, ok, detail, laws):
            checks.append({"stage": stage, "node": node,
                           "verdict": "PASS" if ok else "FAIL",
                           "detail": detail, "laws": list(laws)})
            return ok

        try:
            ident = self._get(did)
            self._require_live(ident)
            check("IDENTITY_ACTIVE", "observe", True,
                  f"status={ident.status}", (4,))
            old = self._current_key(ident)
            check("OLD_KEY_CURRENT", "relate", True,
                  f"prior key {old.kid} is CURRENT", (4,))
            _require_on_curve(new_x, new_y, "rotation key")
            new_fp = key_fingerprint(new_x, new_y)
            if new_fp in ident.keys:
                raise _LCReject("KEY_STATE", "rotation key already known",
                                (4,), "record")
            check("NEW_KEY_VALID", "record", True, "new key on-curve, fresh",
                  (1, 4))
            # THE gate: proof must verify against the PRIOR key. A self-
            # signed-by-new-key rotation never establishes.
            self._verify_sig(old.x, old.y,
                             _stmt_rotate(did, old.kid, new_fp),
                             rotation_proof_sig, "ROTATION_PROOF",
                             "rotation proof (must be prior-key signed)")
            check("ROTATION_PROOF", "record", True,
                  "rotation proof verifies against PRIOR key — "
                  "rotation ESTABLISHED (was CLAIMED)", (1, 2))
            old.status, old.retired_ts = "ROTATED", now
            ident.keys[new_fp] = KeySlot(kid=new_fp, x=new_x, y=new_y,
                                        status="CURRENT", issued_ts=now)
            ident.current_kid = new_fp
            established = {"establishes": ["ROTATION_ESTABLISHED"],
                           "old_kid": old.kid, "new_kid": new_fp}
            loop.update({
                "observe": "rotation request observed (CLAIMED)",
                "record": "prior-key proof recorded valid",
                "decide": "ESTABLISHED: key rotated; prior key ROTATED"})
            check("ESTABLISH", "decide", True, "rotation established", (4,))
            return self._finish("ROTATION", did, checks, loop, claimed,
                                established, "VALID_SIGNATURE",
                                "VALID_ATTESTATION", "SUPPORTED", now)
        except _LCReject as r:
            check(r.stage, r.node, False, r.detail, r.laws)
            loop["decide"] = ("DENY: rotation without prior-key proof "
                              "stays CLAIMED (L2)")
            att_v = ("CLAIMED_ONLY" if r.stage == "ROTATION_PROOF"
                     else "INVALID_ATTESTATION")
            return self._finish("ROTATION", did, checks, loop, claimed, {},
                                "INVALID_SIGNATURE", att_v, "NOT_EVALUATED",
                                now)

    # -- REVOCATION ------------------------------------------------------

    def _taint_delegations(self, ident, kid, reason, now):
        """Attenuation-chain invalidation: every delegation issued under
        `kid`, and every descendant, becomes TAINTED. Returns tainted ids."""
        tainted = []
        # direct: issued under this key
        for d in ident.delegations.values():
            if d.status == "ACTIVE" and d.issuer_kid == kid:
                d.status = "TAINTED"
                tainted.append(d.del_id)
        # transitive: descendants of tainted delegations
        changed = True
        while changed:
            changed = False
            tainted_set = set(tainted)
            for d in ident.delegations.values():
                if d.status == "ACTIVE" and (
                        d.parent_id in tainted_set
                        or any(a in tainted_set for a in d.chain)):
                    d.status = "TAINTED"
                    tainted.append(d.del_id)
                    changed = True
        return tainted

    def revoke_key(self, did, kid, proof_sig, now=None):
        now = time.time() if now is None else now
        claimed = {"did": did, "kid": kid}
        checks, loop = [], {}

        def check(stage, node, ok, detail, laws):
            checks.append({"stage": stage, "node": node,
                           "verdict": "PASS" if ok else "FAIL",
                           "detail": detail, "laws": list(laws)})
            return ok

        try:
            ident = self._get(did)
            self._require_live(ident)
            check("IDENTITY_ACTIVE", "observe", True,
                  f"status={ident.status}", (4,))
            slot = ident.keys.get(kid)
            if slot is None:
                raise _LCReject("KEY_STATE", "unknown kid", (4,), "record")
            if slot.status in ("REVOKED", "COMPROMISED"):
                raise _LCReject("KEY_STATE",
                                f"key already {slot.status}", (4,), "record")
            check("KEY_KNOWN", "record", True,
                  f"kid known, status={slot.status}", (4,))
            # revocation spoken by current key OR the pre-registered
            # recovery key (fail-closed: a stranger's say-so is L2)
            cur = self._current_key(ident)
            stmt = _stmt_revoke(did, kid)
            proven = es384.es384_verify(cur.x, cur.y, stmt, proof_sig or b"")
            used = "current-key"
            if not proven:
                for p in ident.recovery_paths.values():
                    if p.kind == "recovery-key":
                        rx, ry = p.params["x"], p.params["y"]
                        if es384.es384_verify(rx, ry, stmt,
                                              proof_sig or b""):
                            proven, used = True, f"recovery-key:{p.path_id}"
                            break
            if not proven:
                raise _LCReject("REVOCATION_PROOF",
                                "revocation not spoken by current key or "
                                "registered recovery key (L2)", (1, 2),
                                "record")
            check("REVOCATION_PROOF", "relate", True,
                  f"revocation spoken by {used}", (1, 2))
            was_current = (kid == ident.current_kid)
            slot.status, slot.retired_ts = "REVOKED", now
            tainted = self._taint_delegations(ident, kid, "revocation", now)
            # If the CURRENT key was revoked the identity can no longer
            # speak for itself until recovery: _current_key() fails closed.
            established = {"establishes": ["KEY_REVOKED"],
                           "kid": kid, "tainted_delegations": tainted,
                           "was_current": was_current}
            loop["decide"] = (f"ESTABLISHED: key REVOKED; "
                              f"{len(tainted)} delegation(s) tainted")
            check("ESTABLISH", "decide", True, "revocation established", (4,))
            return self._finish("REVOCATION", did, checks, loop, claimed,
                                established, "VALID_SIGNATURE",
                                "VALID_ATTESTATION", "SUPPORTED", now)
        except _LCReject as r:
            check(r.stage, r.node, False, r.detail, r.laws)
            loop["decide"] = f"DENY: {r.stage} failed"
            return self._finish("REVOCATION", did, checks, loop, claimed,
                                {}, "INVALID_SIGNATURE",
                                "INVALID_ATTESTATION", "NOT_EVALUATED", now)

    # -- COMPROMISE ------------------------------------------------------

    def compromise(self, did, kid, report_sig, now=None):
        """COMPROMISE: a key is reported compromised. Report must be
        spoken by a known identity key or the registered recovery key —
        a stranger's report is an assertion (L2), not evidence. Effect:
        key -> COMPROMISED, ALL derived delegations tainted (transitive),
        device binding tainted, identity -> COMPROMISED. Compromise is
        one-way: nothing un-compromises."""
        now = time.time() if now is None else now
        claimed = {"did": did, "kid": kid}
        checks, loop = [], {}

        def check(stage, node, ok, detail, laws):
            checks.append({"stage": stage, "node": node,
                           "verdict": "PASS" if ok else "FAIL",
                           "detail": detail, "laws": list(laws)})
            return ok

        try:
            ident = self._get(did)
            self._require_live(ident)
            check("IDENTITY", "observe", True,
                  f"identity known, status={ident.status}", (4,))
            slot = ident.keys.get(kid)
            if slot is None:
                raise _LCReject("KEY_STATE", "unknown kid", (4,), "record")
            if slot.status == "COMPROMISED":
                raise _LCReject("KEY_STATE", "key already COMPROMISED "
                                "(compromise is one-way; nothing to do)",
                                (4,), "record")
            check("KEY_KNOWN", "record", True,
                  f"kid known, status={slot.status}", (4,))
            stmt = _stmt_compromise(did, kid)
            proven, used = False, ""
            for k in ident.keys.values():
                if k.status in ("CURRENT", "SECONDARY", "ROTATED") and \
                        es384.es384_verify(k.x, k.y, stmt, report_sig or b""):
                    proven, used = True, f"identity-key:{k.kid}"
                    break
            if not proven:
                for p in ident.recovery_paths.values():
                    if p.kind == "recovery-key":
                        rx, ry = p.params["x"], p.params["y"]
                        if es384.es384_verify(rx, ry, stmt,
                                              report_sig or b""):
                            proven, used = True, f"recovery-key:{p.path_id}"
                            break
            if not proven:
                raise _LCReject("COMPROMISE_REPORT",
                                "compromise report not spoken by a known "
                                "identity key or registered recovery key — "
                                "a stranger's report is assertion, not "
                                "evidence (L2)", (1, 2), "record")
            check("COMPROMISE_REPORT", "relate", True,
                  f"report spoken by {used}", (1, 2))
            slot.status, slot.retired_ts = "COMPROMISED", now
            if slot.device:
                slot.device.tainted = True
            tainted = self._taint_delegations(ident, kid, "compromise", now)
            ident.status = "COMPROMISED"
            established = {
                "establishes": ["KEY_COMPROMISED",
                                "DELEGATION_CHAIN_TAINTED"],
                "kid": kid, "tainted_delegations": tainted,
                "note": ("compromise is one-way: this key can never return "
                         "to CURRENT; recovery issues a NEW key")}
            loop.update({
                "observe": "compromise report observed",
                "relate": f"report bound to {used}",
                "calculate": (f"{len(tainted)} delegation(s) transitively "
                              f"tainted"),
                "decide": "ESTABLISHED: key COMPROMISED; chain tainted"})
            check("ESTABLISH", "decide", True, "compromise established", (4,))
            return self._finish("COMPROMISE", did, checks, loop, claimed,
                                established, "VALID_SIGNATURE",
                                "VALID_ATTESTATION", "SUPPORTED", now)
        except _LCReject as r:
            check(r.stage, r.node, False, r.detail, r.laws)
            loop["decide"] = f"DENY: {r.stage} failed"
            return self._finish("COMPROMISE", did, checks, loop, claimed,
                                {}, "INVALID_SIGNATURE",
                                "INVALID_ATTESTATION", "NOT_EVALUATED", now)

    # -- RECOVERY --------------------------------------------------------

    def recover(self, did, path_id, proof, new_x, new_y, now=None):
        """RECOVERY: requires a PRE-REGISTERED recovery path. Self-assertion
        ('trust me, I'm the owner') is REJECTED (L2/L3). Compromised keys
        stay compromised — recovery issues a NEW key, never resurrects."""
        now = time.time() if now is None else now
        claimed = {"did": did, "path_id": path_id}
        checks, loop = [], {}

        def check(stage, node, ok, detail, laws):
            checks.append({"stage": stage, "node": node,
                           "verdict": "PASS" if ok else "FAIL",
                           "detail": detail, "laws": list(laws)})
            return ok

        try:
            ident = self._get(did)
            self._require_live(ident)
            check("IDENTITY", "observe", True,
                  f"identity known, status={ident.status}", (4,))
            path = ident.recovery_paths.get(path_id)
            if path is None:
                raise _LCReject(
                    "PATH_PREREGISTERED",
                    f"no pre-registered recovery path {path_id!r}: "
                    f"recovery by self-assertion is REJECTED (L2/L3). "
                    f"Register a path BEFORE you need it.", (2, 3, 4),
                    "relate")
            check("PATH_PREREGISTERED", "relate", True,
                  f"path {path_id} ({path.kind}) was pre-registered", (4,))
            _require_on_curve(new_x, new_y, "recovery key")
            new_fp = key_fingerprint(new_x, new_y)
            if new_fp in ident.keys:
                raise _LCReject("KEY_STATE",
                                "recovery key already known to identity",
                                (4,), "record")
            check("NEW_KEY_VALID", "record", True,
                  "recovery key on-curve and fresh", (1, 4))
            stmt = _stmt_recover(did, new_fp)
            if path.kind == "recovery-key":
                rx, ry = path.params["x"], path.params["y"]
                sig = (proof or {}).get("sig", b"")
                self._verify_sig(rx, ry, stmt, sig, "RECOVERY_PROOF",
                                 "recovery-key proof")
                check("RECOVERY_PROOF", "relate", True,
                      "recovery-key signature verifies", (1, 2))
            elif path.kind == "vouch-quorum":
                vouches = (proof or {}).get("vouches", [])
                thr = path.params["threshold"]
                reg = {v["did"]: v for v in path.params["vouchers"]}
                good = 0
                for v in vouches:
                    vd = v.get("voucher_did", "")
                    r = reg.get(vd)
                    if r is None:
                        continue  # not a pre-registered voucher: ignored
                    if v.get("for_did") != did:
                        continue
                    if v.get("new_key_fp") != new_fp:
                        continue
                    vts = v.get("ts", 0)
                    if abs(now - vts) > VOUCH_WINDOW:
                        continue  # stale vouch
                    if es384.es384_verify(
                            r["x"], r["y"],
                            _stmt_vouch(vd, did, new_fp, vts),
                            v.get("sig", b"")):
                        good += 1
                if good < thr:
                    raise _LCReject(
                        "RECOVERY_PROOF",
                        f"vouch quorum not met: {good}/{thr} valid fresh "
                        f"vouches from pre-registered vouchers "
                        f"(relationship evidence only; institutional "
                        f"vouches are not registered and cannot count)",
                        (1, 2, 4), "relate")
                check("RECOVERY_PROOF", "relate", True,
                      f"vouch quorum met: {good}/{thr} (web-of-trust "
                      f"relationship evidence)", (1, 2))
            elif path.kind == "device":
                raise _LCReject("RECOVERY_PROOF",
                                "device-path recovery requires an "
                                "interactive device ceremony; not available "
                                "in this offline module (fail closed)",
                                (4,), "relate")
            # DECIDE: issue the NEW key; compromised stay compromised.
            for k in ident.keys.values():
                if k.status == "CURRENT":
                    k.status, k.retired_ts = "ROTATED", now
            ident.keys[new_fp] = KeySlot(kid=new_fp, x=new_x, y=new_y,
                                        status="CURRENT", issued_ts=now)
            ident.current_kid = new_fp
            ident.status = "ACTIVE"
            compromised_still = sorted(
                k for k, s in ident.keys.items() if s.status == "COMPROMISED")
            established = {"establishes": ["RECOVERY_ESTABLISHED"],
                           "new_kid": new_fp,
                           "compromised_keys_still_compromised":
                               compromised_still,
                           "note": "recovery issues a NEW key; compromised "
                                   "keys are never resurrected"}
            loop["decide"] = ("ESTABLISHED: recovery via pre-registered "
                              f"path {path_id}; new key CURRENT")
            check("ESTABLISH", "decide", True, "recovery established", (4,))
            return self._finish("RECOVERY", did, checks, loop, claimed,
                                established, "VALID_SIGNATURE",
                                "VALID_ATTESTATION", "SUPPORTED", now)
        except _LCReject as r:
            check(r.stage, r.node, False, r.detail, r.laws)
            loop["decide"] = f"DENY: {r.stage} failed"
            att_v = ("CLAIMED_ONLY" if r.stage in ("PATH_PREREGISTERED",
                                                  "RECOVERY_PROOF")
                     else "INVALID_ATTESTATION")
            return self._finish("RECOVERY", did, checks, loop, claimed, {},
                                "INVALID_SIGNATURE", att_v, "NOT_EVALUATED",
                                now)

    # -- DELEGATION (macaroon/biscuit-style, attenuable) ------------------

    @staticmethod
    def _caveats_subset(child, parent):
        """Attenuation: child scope must be ⊆ parent scope. Any escape ->
        (False, reason)."""
        if not set(child.get("actions", [])) <= set(parent.get("actions", [])):
            return False, "child actions exceed parent actions"
        for r in child.get("resources", []):
            if not any(r == p or r.startswith(p if p.endswith("/")
                                             else p + "/")
                       for p in parent.get("resources", [])):
                return False, f"child resource {r!r} outside parent scope"
        if child.get("not_after", 0) > parent.get("not_after", 0):
            return False, "child not_after exceeds parent not_after"
        if child.get("not_before", 0) < parent.get("not_before", 0):
            return False, "child not_before precedes parent not_before"
        return True, "attenuation holds"

    def delegate(self, issuer_did, issuer_kid, subject_did, caveats,
                 parent_id, issuer_priv, now=None):
        """Issue an attenuable capability token. Caveats can only narrow.
        The token is ESTABLISHED (signed, scoped, chained) — never
        authorized by this module."""
        now = time.time() if now is None else now
        claimed = {"issuer_did": issuer_did, "issuer_kid": issuer_kid,
                   "subject_did": subject_did, "caveats": caveats,
                   "parent_id": parent_id}
        checks, loop = [], {}

        def check(stage, node, ok, detail, laws):
            checks.append({"stage": stage, "node": node,
                           "verdict": "PASS" if ok else "FAIL",
                           "detail": detail, "laws": list(laws)})
            return ok

        try:
            ident = self._get(issuer_did)
            self._require_live(ident)
            check("ISSUER_ACTIVE", "observe", True,
                  f"issuer status={ident.status}", (4,))
            slot = ident.keys.get(issuer_kid)
            if slot is None or slot.status not in ("CURRENT", "SECONDARY"):
                raise _LCReject("KEY_USABLE",
                                f"issuer key {issuer_kid}: status "
                                f"{slot.status if slot else 'unknown'} — "
                                f"compromised/revoked/rotated keys cannot "
                                f"delegate (chain invalidation)", (1, 4),
                                "record")
            check("KEY_USABLE", "record", True,
                  f"issuer key {issuer_kid} usable ({slot.status})", (1, 4))
            # private key must match the claimed public slot (L1)
            gx, gy = es384.point_mul(issuer_priv, es384.G)
            if (gx, gy) != (slot.x, slot.y):
                raise _LCReject("KEY_USABLE",
                                "issuer private key does not match the "
                                "pinned public key (L1)", (1,), "record")
            check("KEY_MATCH", "record", True,
                  "issuer key material matches pinned slot", (1,))
            # parent chain
            chain, parent_caveats = [], None
            if parent_id is not None:
                parent = ident.delegations.get(parent_id)
                if parent is None:
                    raise _LCReject("PARENT", "parent delegation unknown",
                                    (4,), "relate")
                if parent.status != "ACTIVE":
                    raise _LCReject("PARENT",
                                    f"parent delegation {parent.status}: "
                                    f"tainted/revoked parents cannot "
                                    f"delegate", (4,), "relate")
                if parent.subject_did != subject_did:
                    raise _LCReject("PARENT",
                                    "parent subject != delegation subject "
                                    "(cross-subject chain rejected)", (1, 4),
                                    "relate")
                parent_caveats = parent.caveats
                chain = parent.chain + [parent.del_id]
                check("PARENT_VALID", "relate", True,
                      f"parent {parent_id} ACTIVE, subject matches", (4,))
            else:
                parent_caveats = {"actions": caveats.get("actions", []),
                                  "resources": caveats.get("resources", []),
                                  "not_before": caveats.get("not_before", 0),
                                  "not_after": now + MAX_DELEGATION_TTL}
            # ATTENUATION gate
            ok_att, why = self._caveats_subset(caveats, parent_caveats)
            if not ok_att:
                raise _LCReject("ATTENUATION",
                                f"attenuation escape: {why} "
                                f"(caveats may only narrow — macaroon "
                                f"semantics)", (2, 4), "calculate")
            check("ATTENUATION", "calculate", True,
                  "child caveats ⊆ parent scope", (2, 4))
            if caveats.get("not_after", 0) > now + MAX_DELEGATION_TTL:
                raise _LCReject("ATTENUATION",
                                "delegation lifetime exceeds "
                                f"{MAX_DELEGATION_TTL}s bound (capability "
                                f"tokens are bounded, always)", (4,),
                                "calculate")
            if caveats.get("not_after", 0) <= now:
                raise _LCReject("BOUNDED",
                                "delegation already expired at issuance "
                                "(fail closed)", (4,), "calculate")
            check("BOUNDED", "calculate", True,
                  "delegation lifetime bounded and in the future", (4,))
            # subject root policy (delegation cannot launder a forbidden root)
            skind = classify_did(subject_did)
            if skind not in ALLOWED_ROOTS:
                raise _LCReject("SUBJECT_ROOT",
                                f"delegation subject root {skind!r} "
                                f"forbidden (Amendment 4)", (1, 4), "relate")
            check("SUBJECT_ROOT", "relate", True,
                  f"subject root {skind} self-sovereign", (1, 4))
            # MINT
            del_id = "del-" + uuid.uuid4().hex[:12]
            payload = {"v": 1, "del_id": del_id, "issuer_did": issuer_did,
                       "issuer_kid": issuer_kid, "sub": subject_did,
                       "caveats": caveats, "parent": parent_id,
                       "chain": chain, "issued_at": now}
            canonical = json.dumps(payload, separators=(",", ":"),
                                   sort_keys=True).encode()
            import secrets as _s
            sig = es384.es384_sign(issuer_priv, canonical,
                                   k=_s.randbelow(es384.N - 1) + 1)
            token = (_b64u_encode(canonical) + "."
                     + _b64u_encode(sig)).encode()
            ident.delegations[del_id] = DelegationRecord(
                del_id=del_id, issuer_did=issuer_did, issuer_kid=issuer_kid,
                subject_did=subject_did, caveats=caveats, parent_id=parent_id,
                chain=chain, issued_ts=now)
            established = {"establishes": ["DELEGATION_ESTABLISHED"],
                           "del_id": del_id, "chain": chain,
                           "token": token.decode(),
                           "note": ("token is a SIGNED, SCOPED, CHAINED "
                                    "capability — SUPPORTED when verified, "
                                    "never AUTHORIZED by this module")}
            loop.update({
                "observe": "delegation request observed (CLAIMED)",
                "record": f"issuer key {issuer_kid} pinned and usable",
                "relate": "attenuation + subject root bound",
                "calculate": "caveats verified ⊆ parent scope",
                "decide": "ESTABLISHED: capability token minted"})
            check("ESTABLISH", "decide", True, "delegation established", (4,))
            return self._finish("DELEGATION_ISSUE", issuer_did, checks, loop,
                                claimed, established, "VALID_SIGNATURE",
                                "VALID_ATTESTATION", "SUPPORTED", now)
        except _LCReject as r:
            check(r.stage, r.node, False, r.detail, r.laws)
            loop["decide"] = f"DENY: {r.stage} failed"
            return self._finish("DELEGATION_ISSUE", issuer_did, checks, loop,
                                claimed, {}, "INVALID_SIGNATURE",
                                "INVALID_ATTESTATION", "NOT_EVALUATED", now)

    def verify_delegation(self, token: bytes, expected_subject, action,
                          resource, now=None):
        """USE-PHASE verification of a capability token. Returns SUPPORTED
        only if: signature valid, issuer key usable, no tainted ancestor,
        subject binds, action/resource within caveats, fresh. NEVER
        authorized."""
        now = time.time() if now is None else now
        claimed = {"expected_subject": expected_subject, "action": action,
                   "resource": resource}
        checks, loop = [], {}

        def check(stage, node, ok, detail, laws):
            checks.append({"stage": stage, "node": node,
                           "verdict": "PASS" if ok else "FAIL",
                           "detail": detail, "laws": list(laws)})
            return ok

        def deny(stage, node, detail, laws, sup_v="UNSUPPORTED",
                 sig_v="VALID_SIGNATURE"):
            check(stage, node, False, detail, laws)
            loop["decide"] = f"DENY: {stage} failed"
            return self._finish("DELEGATION_VERIFY", "", checks, loop,
                                claimed, {}, sig_v, "INVALID_ATTESTATION"
                                if sig_v == "INVALID_SIGNATURE"
                                else "VALID_ATTESTATION", sup_v, now)

        # OBSERVE: structural
        try:
            parts = token.split(b".")
            if len(parts) != 2:
                raise _LCReject("STRUCTURAL",
                                "delegation token must be 2 parts", (2,),
                                "observe")
            payload = json.loads(_b64u_decode(parts[0]).decode())
            sig = _b64u_decode(parts[1])
            if not isinstance(payload, dict):
                raise ValueError("not a dict")
            check("STRUCTURAL", "observe", True, "token parses", (2,))
            loop["observe"] = "delegation token observed"
        except _LCReject as r:
            return deny(r.stage, r.node, r.detail, r.laws,
                        sig_v="INVALID_SIGNATURE")
        except Exception as e:
            return deny("STRUCTURAL", "observe", f"token undecodable: {e}",
                        (2, 4), sig_v="INVALID_SIGNATURE")

        issuer_did = payload.get("issuer_did", "")
        ident = self.identities.get(issuer_did)
        if ident is None:
            return deny("ISSUER", "relate", "issuer identity unknown",
                        (1, 4), sig_v="NOT_EVALUATED")
        check("ISSUER", "relate", True, "issuer identity known", (1,))

        # RECORD: signature under the pinned issuer key
        slot = ident.keys.get(payload.get("issuer_kid", ""))
        if slot is None:
            return deny("KID", "record", "issuer kid not pinned", (1,),
                        sig_v="INVALID_SIGNATURE")
        canonical = json.dumps(payload, separators=(",", ":"),
                               sort_keys=True).encode()
        if not es384.es384_verify(slot.x, slot.y, canonical, sig):
            return deny("SIGNATURE", "record",
                        "delegation signature invalid", (1,),
                        sig_v="INVALID_SIGNATURE")
        check("SIGNATURE", "record", True,
              f"valid under pinned {slot.kid}", (1,))
        loop["record"] = "signature recorded valid"

        # RELATE: key status + chain taint
        if slot.status not in ("CURRENT", "SECONDARY"):
            return deny("KEY_STATUS", "relate",
                        f"issuer key {slot.status}: compromised/revoked/"
                        f"rotated keys confer nothing", (1, 4))
        check("KEY_STATUS", "relate", True,
              f"issuer key usable ({slot.status})", (1, 4))
        rec = ident.delegations.get(payload.get("del_id", ""))
        tainted_ancestors = []
        if rec is not None and rec.status != "ACTIVE":
            return deny("CHAIN_TAINT", "relate",
                        f"this delegation is {rec.status}", (1, 4))
        for aid in payload.get("chain", []) + \
                ([payload.get("parent")] if payload.get("parent") else []):
            a = ident.delegations.get(aid)
            if a is None or a.status != "ACTIVE":
                tainted_ancestors.append(aid)
        if tainted_ancestors:
            return deny("CHAIN_TAINT", "relate",
                        f"attenuation chain invalidated via {tainted_ancestors}: "
                        f"compromise taints derived delegations", (1, 4))
        check("CHAIN_TAINT", "relate", True,
              "no tainted ancestor in attenuation chain", (1, 4))
        loop["relate"] = "chain bound: no taint"

        # CALCULATE: subject bind, scope, freshness
        if payload.get("sub") != expected_subject:
            return deny("SUBJECT_BIND", "calculate",
                        f"token sub != presented subject "
                        f"(cross-subject replay rejected)", (1, 4))
        check("SUBJECT_BIND", "calculate", True,
              "subject binds to presented identity", (1,))
        cav = payload.get("caveats", {})
        if action not in cav.get("actions", []):
            return deny("SCOPE", "calculate",
                        f"action {action!r} not in caveats "
                        f"{cav.get('actions')}", (2, 4))
        if not any(resource == p or resource.startswith(
                p if p.endswith("/") else p + "/")
                   for p in cav.get("resources", [])):
            return deny("SCOPE", "calculate",
                        f"resource {resource!r} outside caveat scope", (2, 4))
        check("SCOPE", "calculate", True,
              "action+resource within caveats", (2, 4))
        nb, na = cav.get("not_before", 0), cav.get("not_after", 0)
        if not (nb <= now <= na):
            return deny("FRESHNESS", "calculate",
                        f"token not fresh (window [{nb},{na}], now={now})",
                        (4,))
        check("FRESHNESS", "calculate", True, "within caveat window", (4,))
        established = {
            "establishes": ["DELEGATION_SUPPORTED"],
            "del_id": payload.get("del_id"),
            "note": ("SUPPORTED: the token is genuine, scoped, fresh, "
                     "untainted. This is NOT authorization — the consuming "
                     "policy decides.")}
        loop["decide"] = "SUPPORTED (never authorized by this module)"
        check("ESTABLISH", "decide", True, "delegation supported", (4,))
        return self._finish("DELEGATION_VERIFY", issuer_did, checks, loop,
                            claimed, established, "VALID_SIGNATURE",
                            "VALID_ATTESTATION", "SUPPORTED", now)

    # -- EXPIRY SWEEP ----------------------------------------------------

    def expire_sweep(self, now=None):
        now = time.time() if now is None else now
        expired = []
        for ident in self.identities.values():
            for d in ident.delegations.values():
                if d.status == "ACTIVE" and \
                        d.caveats.get("not_after", 0) <= now:
                    d.status = "EXPIRED"
                    expired.append(d.del_id)
        checks = [{"stage": "EXPIRY_SWEEP", "node": "calculate",
                   "verdict": "PASS",
                   "detail": f"{len(expired)} delegation(s) expired",
                   "laws": [4]}]
        loop = {"calculate": "swept delegation windows",
                "decide": f"ESTABLISHED: {len(expired)} expired"}
        return self._finish("EXPIRY_SWEEP", "", checks, loop, {}, {
            "establishes": ["EXPIRY_SWEPT"], "expired": expired},
            "VALID_SIGNATURE", "VALID_ATTESTATION", "SUPPORTED", now)

    # -- TERMINATION -----------------------------------------------------

    def terminate(self, did, proof_sig, now=None):
        """TERMINATION: terminal. All keys revoked, all delegations
        invalidated. No transition out."""
        now = time.time() if now is None else now
        claimed = {"did": did}
        checks, loop = [], {}

        def check(stage, node, ok, detail, laws):
            checks.append({"stage": stage, "node": node,
                           "verdict": "PASS" if ok else "FAIL",
                           "detail": detail, "laws": list(laws)})
            return ok

        try:
            ident = self._get(did)
            if ident.status == "TERMINATED":
                raise _LCReject("IDENTITY", "already TERMINATED", (4,),
                                "observe")
            check("IDENTITY", "observe", True, "identity known", (4,))
            # spoken by current key or registered recovery key
            stmt = _stmt_terminate(did)
            proven, used = False, ""
            try:
                cur = self._current_key(ident)
                if es384.es384_verify(cur.x, cur.y, stmt, proof_sig or b""):
                    proven, used = True, "current-key"
            except _LCReject:
                pass
            if not proven:
                for p in ident.recovery_paths.values():
                    if p.kind == "recovery-key":
                        rx, ry = p.params["x"], p.params["y"]
                        if es384.es384_verify(rx, ry, stmt,
                                              proof_sig or b""):
                            proven, used = True, f"recovery-key:{p.path_id}"
                            break
            if not proven:
                raise _LCReject("TERMINATION_PROOF",
                                "termination not spoken by current key or "
                                "registered recovery key (L2)", (1, 2),
                                "record")
            check("TERMINATION_PROOF", "relate", True,
                  f"spoken by {used}", (1, 2))
            n_keys, n_dels = 0, 0
            for k in ident.keys.values():
                if k.status not in ("REVOKED", "COMPROMISED"):
                    k.status, k.retired_ts = "REVOKED", now
                    n_keys += 1
            for d in ident.delegations.values():
                if d.status == "ACTIVE":
                    d.status = "INVALIDATED"
                    n_dels += 1
            ident.status = "TERMINATED"
            established = {"establishes": ["IDENTITY_TERMINATED"],
                           "keys_revoked": n_keys,
                           "delegations_invalidated": n_dels,
                           "note": "terminal state: no transition out"}
            loop["decide"] = "ESTABLISHED: identity TERMINATED"
            check("ESTABLISH", "decide", True, "termination established",
                  (4,))
            return self._finish("TERMINATION", did, checks, loop, claimed,
                                established, "VALID_SIGNATURE",
                                "VALID_ATTESTATION", "SUPPORTED", now)
        except _LCReject as r:
            check(r.stage, r.node, False, r.detail, r.laws)
            loop["decide"] = f"DENY: {r.stage} failed"
            return self._finish("TERMINATION", did, checks, loop, claimed,
                                {}, "INVALID_SIGNATURE",
                                "INVALID_ATTESTATION", "NOT_EVALUATED", now)


# Design note (rejected shape, documented not implemented): an early
# draft had the module look up private keys by public key to mint
# delegation tokens. That is an oracle the module must never have — the
# private key is supplied explicitly by the caller (delegate() takes
# issuer_priv). The module verifies; it never holds signing oracles.
