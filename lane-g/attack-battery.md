# LANE G — Attack Battery Specification

**Mission:** attack every adapter and the generic verifier. Destructive-potential
tests run as synthetic fixture → disposable env → controlled test → recorded result.
Every rejection produces a RECEIPT naming the failed check.

**Doctrine:** formal kernel (Amendment 3, exact formulations):
- L1: Names don't create provenance.
- L2: Assertions don't create evidence.
- L3: Observation doesn't create authority.
- L4: A verifier that cannot reject is not a verifier.

**Triple split:** CLAIMED (caller-declared, untrusted) vs ESTABLISHED
(verifier-derived) vs AUTHORIZED (policy output) — never collapsed.

## Batteries (all executable, all in `battery/`)

| Battery | Target | Tests | Result |
|---|---|---|---|
| `m1_harness.py` + `m1_attacks.py` | Synthetic JWT/ES384/JWKS/EAT reference verifier (disposable) | 25 | 25/25 |
| `m2_attacks.py` | Live desk/governor/receipt MCP servers | 22 | 17/22 (5 holes) |
| `a_attacks.py` | Lane A NRAS/EAT adapter (`verify.py`, `jwks.py`) | 30 | 27/30 (3 gaps) |
| `b_attacks.py` | Lane B OpenRouter adapter (offline, monkeypatched transport) | 11 | 11/11 (1 hole found) |
| `e_attacks.py` | Lane E generic verifier (`verifier.py`, `es384.py`) — independent | 35 | 33/35 (2 holes) |

"As expected" counts treat documented holes as FAIL verdicts — a FAIL in the
battery log means **hole confirmed**, not test error. See `results-matrix.md`.

## Message-1 (crypto adapter nasties)

M1-01 modified payload/unchanged sig · M1-02 modified sig · M1-03 unknown kid ·
M1-04 wrong issuer · M1-05 wrong nonce · M1-06 expired exp · M1-07 future iat ·
M1-08 missing exp · M1-09 malformed ES384 · M1-10a/b/c/d alg confusion
(none/RS256/HS256) · M1-11 duplicate JWT claims · M1-12a/b duplicate JWKS kids
(exact + whitespace sibling) · M1-13 malformed EC coords · M1-14 wrong curve ·
M1-15 JWKS rotation · M1-16a/b/c stale/empty/unreachable JWKS · M1-17 valid sig +
unacceptable claim · M1-18 valid attestation + unauthorized action · M1-00
positive control.

## Message-2 (cross-system)

M2-00 R020 verbatim · M2-00C warranted control · M2-01 caller-authored authority
envelope · M2-02 stale envelope · M2-03 cross-subject replay · M2-04 mutual
corroboration · M2-05 renamed claim_kind · M2-06 wrapped meta-claim (licensed) ·
M2-07 tainted row · M2-08 no evidence · M2-09 forged execution record ·
M2-10/13/14/15 governor gates · M2-11 authority.verify · M2-12 lease.inspect ·
M2-16 receipt id-collision · M2-17 unknown provenance · M2-18 SCITT equivocation
(double resolve) · M2-19 prereg digest tamper · M2-20 label influence.

## Lane-targeted series

- **A-series** (lane-a): all M1 nasties against the real `verify_eat`, plus
  A-14 duplicate claims, A-15 duplicate JWKS kids, A-16 att_result=false,
  A-17 unverified digests, A-18 nonce replay, A-19 stale keyset, A-20
  cross-trust-domain, A-23/24 key material, A-26 triple-split gate, A-27
  unknown claims.
- **B-series** (lane-b): B-01 silent fallback, B-02 consumer misattribution,
  B-03 zero-corroboration receipt, B-04 usage mismatch, B-05a/b/c INV1 guard
  (+override hole), B-06 claimant over-tagging, B-07 URL injection, B-08
  promotion demand, B-09 no AUTHORIZED.
- **E-series** (lane-e): E-00..E-14 nasties, **E-R020** generalized +
  **E-R020C** control, E-C1..C4 CLAIMED→AUTHORIZED influence attempts,
  E-OR1..OR3 over-reduction, E-V1A/B/C in-toto v1 validity, E-H1/H2 receipt
  HMAC, E-X1 crypto cross-validation, E-S1..S3 SPIFFE.

## UNTESTABLE (with reason — never silent omission)

- **K-series (Kubernetes):** all K8s-dependent attacks UNTESTABLE — no cluster
  reachable from this environment (lane D, DISPROVEN 2026-10-06; boundary
  HELD per `lane-d-boundary-audit.md`). Includes: valid K8s observation +
  unauthorized action, K8s object mutation between observation and decision,
  Sigstore Policy Controller admission attacks → deferred spec at
  `deferred/policy-controller-attacks.md` alongside lane D's K8s mapping.
- **Live-provider attacks:** OpenRouter/NRAS live calls not executed (no
  secret access in this lane; synthetic fixtures only). Lane B's live
  findings (silent fallback PROVEN by lane B) are consumed as established
  premises for the offline consumer-contract attacks.
