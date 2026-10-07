# Lane E attack battery report

**32/32 passed** (fixed test time; pure-Python ES384, OpenSSL cross-validated)

| attack | result | expected failure | receipt |
|---|---|---|---|
| green-nras | PASS | — | `receipts/att-854c186c389c.json` |
| green-spiffe | PASS | — | `receipts/att-a95955f886f6.json` |
| tampered-payload | PASS | SIGNATURE | `receipts/att-1b3d71b6ef44.json` |
| tampered-signature | PASS | SIGNATURE | `receipts/att-82bfcdab6422.json` |
| wrong-kid | PASS | KID | `receipts/att-545e48bdc4a0.json` |
| unknown-kid | PASS | KID | `receipts/att-cd6651961bcd.json` |
| wrong-issuer | PASS | ISSUER | `receipts/att-fb8e166a38f9.json` |
| wrong-nonce | PASS | NONCE | `receipts/att-922ed225e564.json` |
| expired-exp | PASS | EXP | `receipts/att-cb3b8fe95026.json` |
| future-iat | PASS | IAT | `receipts/att-190e5472e218.json` |
| missing-exp | PASS | EXP | `receipts/att-0eaf7135f75e.json` |
| malformed-sig | PASS | SIGNATURE | `receipts/att-5bd03c141743.json` |
| alg-none | PASS | ALG | `receipts/att-a8e448a3c1d4.json` |
| alg-rs256 | PASS | ALG | `receipts/att-870e04a67199.json` |
| alg-hs256 | PASS | ALG | `receipts/att-637d4cdd69d7.json` |
| duplicate-claims | PASS | STRUCTURAL | `receipts/att-7d12117d0920.json` |
| duplicate-jwks-kids | PASS | JWKS_LOAD | `receipts/att-19348bd2f6c8.json` |
| malformed-ec-coords | PASS | JWKS_LOAD | `receipts/att-ff91427a2ab3.json` |
| wrong-curve | PASS | JWKS_LOAD | `receipts/att-5265b9829fb0.json` |
| empty-jwks | PASS | JWKS_LOAD | `receipts/att-5fae4d3f3658.json` |
| unreachable-jwks | PASS | JWKS_FETCH | `receipts/att-0b5a8e210762.json` |
| key-rotation | PASS | — | `receipts/att-b55e4d715c6d.json` |
| stale-jwks | PASS | KID | `receipts/att-f17a95a4a22a.json` |
| att-result-false | PASS | SUPPORT,POLICY | `receipts/att-c124e3fff071.json` |
| unauthorized-action | PASS | POLICY | `receipts/att-a55f03749c5a.json` |
| r020-triple-split | PASS | POLICY | `receipts/att-e7badac246c9.json` |
| digest-mismatch | PASS | DIGEST_PIN | `receipts/att-8ed00ef2daf0.json` |
| digest-match | PASS | — | `receipts/att-6dd1e3ad1853.json` |
| spiffe-wrong-audience | PASS | NONCE | `receipts/att-68ae78793cfa.json` |
| spiffe-wrong-trust-domain | PASS | ISSUER | `receipts/att-fe8d2cbde99f.json` |
| in-toto-statement-shape | PASS | — | `receipts/att-ded6d5de53b8.json` |
| unpinned-attacker-key | PASS | KID | `receipts/att-98e52de75cbc.json` |
<!-- LIFECYCLE-BATTERY -->

## Identity lifecycle battery (identity_lifecycle.py)

**28/28 passed** (fixed test time; pure-Python ES384). Every transition receipted; module never emits an authorized verdict (negative capability, source-scanned + per-receipt asserted).

| attack | result | expected failure | receipt |
|---|---|---|---|
| green-full-lifecycle | PASS | — | `receipts/id-dcb5c7ec3a38.json` |
| green-delegation-chain | PASS | — | `receipts/id-a54aa2da9e02.json` |
| green-vouch-recovery | PASS | — | `receipts/id-5110a4dd8ea5.json` |
| compromised-key-use | PASS | KEY_STATUS | `receipts/id-f4840d654982.json` |
| compromised-chain-taint | PASS | CHAIN_TAINT | `receipts/id-a98820e87086.json` |
| revoked-then-used | PASS | KEY_USABLE | `receipts/id-efc50f6ef917.json` |
| rotated-key-use | PASS | KEY_USABLE | `receipts/id-a919736c694d.json` |
| delegation-scope-violation | PASS | SCOPE | `receipts/id-ca42834d38ca.json` |
| attenuation-escape | PASS | ATTENUATION | `receipts/id-3bd1e894a606.json` |
| rotation-no-proof | PASS | ROTATION_PROOF | `receipts/id-aad9184acfe7.json` |
| self-asserted-recovery | PASS | PATH_PREREGISTERED | `receipts/id-db3727d8edcb.json` |
| kyc-root-smuggle | PASS | ROOT_POLICY | `receipts/id-f0ccfce5b33f.json` |
| govt-id-root | PASS | ROOT_POLICY | `receipts/id-e214ea4d4d39.json` |
| bank-kyc-root | PASS | ROOT_POLICY | `receipts/id-b4fb479ea8e0.json` |
| phone-root | PASS | ROOT_POLICY | `receipts/id-e093d0423100.json` |
| phone-did-root | PASS | ROOT_FORMAT | `receipts/id-68e3126a1679.json` |
| did-web-root | PASS | ROOT_FORMAT | `receipts/id-ecf8c4127bec.json` |
| did-ion-root | PASS | ROOT_FORMAT | `receipts/id-b3bda2758583.json` |
| oidc-email-root | PASS | ROOT_POLICY | `receipts/id-7cc944f3e298.json` |
| expired-delegation-use | PASS | FRESHNESS | `receipts/id-f8be0f3b888b.json` |
| cross-subject-replay | PASS | SUBJECT_BIND | `receipts/id-ae4604282923.json` |
| tampered-delegation | PASS | SIGNATURE | `receipts/id-26b8c812d8f5.json` |
| taint-propagation | PASS | PARENT | `receipts/id-3cf7c05077f5.json` |
| terminated-identity | PASS | IDENTITY | `receipts/id-95b7fc1215a9.json` |
| no-proof-birth | PASS | POSSESSION | `receipts/id-3adad44d3352.json` |
| double-birth | PASS | UNIQUENESS | `receipts/id-ac4fdffb65cd.json` |
| negative-capability-source-scan | PASS | — | `receipts/id-91af7b372568.json` |
| receipt-verify-spotcheck | PASS | — | `receipts/id-91af7b372568.json` |
