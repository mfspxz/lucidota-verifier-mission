# es384.py — Pure-Python ECDSA verification over NIST P-384 (SECP384R1).
# No third-party crypto libraries (box has none installed; $0/no-card, no new infra).
# P-384 params are public NIST/SECG constants. SHA-384 from hashlib.
# Verifier use ONLY: signature verification. NOT a general crypto primitive.

import hashlib

# NIST P-384 (SECP384R1) domain parameters.
# VERIFIED against the box's OpenSSL 3.0.13 (openssl ecparam -param_enc explicit)
# — my handwritten SEC2 constants were wrong on B and Gx; the oracle caught it.
# G verified on-curve with these P/A/B before hardcoding.
P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff
A = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc
B = 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef
GX = 0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7
GY = 0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f
N = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973
NBYTES = 48  # ceil(384/8)

INFINITY = (None, None)


def _inv(a, m):
    return pow(a, -1, m)


def point_add(p, q):
    if p[0] is None:
        return q
    if q[0] is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2 and (y1 + y2) % P == 0:
        return INFINITY
    if p == q:
        lam = ((3 * x1 * x1 + A) * _inv((2 * y1) % P, P)) % P
    else:
        lam = ((y2 - y1) * _inv((x2 - x1) % P, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def point_mul(k, p):
    k = k % N
    result = INFINITY
    addend = p
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


G = (GX, GY)


def on_curve(x, y):
    return (y * y - x * x * x - A * x - B) % P == 0


def es384_verify(pub_x, pub_y, msg, sig):
    """Verify an ES384 signature.
    pub_x/pub_y: ints. msg: bytes (signing input, e.g. b64header.b64payload).
    sig: 96 raw bytes R||S. Returns True/False. Fail closed: any malformed
    input returns False, never raises into the caller.
    """
    try:
        if len(sig) != 96:
            return False
        r = int.from_bytes(sig[:48], "big")
        s = int.from_bytes(sig[48:], "big")
        if not (1 <= r < N and 1 <= s < N):
            return False
        if not (0 <= pub_x < P and 0 <= pub_y < P and on_curve(pub_x, pub_y)):
            return False
        e = int.from_bytes(hashlib.sha384(msg).digest(), "big")
        w = _inv(s, N)
        u1 = (e * w) % N
        u2 = (r * w) % N
        x1, _ = point_add(point_mul(u1, G), point_mul(u2, (pub_x, pub_y)))
        if x1 is None:
            return False
        return (x1 % N) == r
    except Exception:
        return False


def es384_sign(priv_d, msg, k=None):
    """Sign with a test key (attack battery ONLY). k must be random in [1,N-1]
    for any real use; callers pass secrets.randbelow(N)."""
    if k is None:
        raise ValueError("explicit k required")
    e = int.from_bytes(hashlib.sha384(msg).digest(), "big")
    x1, _ = point_mul(k, G)
    r = x1 % N
    if r == 0:
        raise ValueError("bad k")
    s = ((_inv(k, N) * (e + r * priv_d)) % N)
    if s == 0:
        raise ValueError("bad k")
    return r.to_bytes(48, "big") + s.to_bytes(48, "big")
