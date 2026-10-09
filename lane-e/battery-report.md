# Lane E attack battery report

**32/32 passed** (fixed test time; pure-Python ES384, OpenSSL cross-validated)

| attack | result | expected failure | receipt |
|---|---|---|---|
| green-nras | PASS | — | `receipts/att-0d340020e166.json` |
| green-spiffe | PASS | — | `receipts/att-6fb18dc77265.json` |
| tampered-payload | PASS | SIGNATURE | `receipts/att-11f931e58299.json` |
| tampered-signature | PASS | SIGNATURE | `receipts/att-28bcc7632f3d.json` |
| wrong-kid | PASS | KID | `receipts/att-4d63181a582f.json` |
| unknown-kid | PASS | KID | `receipts/att-1037eb23afaf.json` |
| wrong-issuer | PASS | ISSUER | `receipts/att-24ba243732e6.json` |
| wrong-nonce | PASS | NONCE | `receipts/att-9a7e3c35cb2c.json` |
| expired-exp | PASS | EXP | `receipts/att-37d19b99cfcf.json` |
| future-iat | PASS | IAT | `receipts/att-f15a718d0fe7.json` |
| missing-exp | PASS | EXP | `receipts/att-abab1e4bd3cc.json` |
| malformed-sig | PASS | SIGNATURE | `receipts/att-ed27870d34d4.json` |
| alg-none | PASS | ALG | `receipts/att-c3043f64bf4b.json` |
| alg-rs256 | PASS | ALG | `receipts/att-77891345dd3f.json` |
| alg-hs256 | PASS | ALG | `receipts/att-14d291e510ba.json` |
| duplicate-claims | PASS | STRUCTURAL | `receipts/att-8ef68d3dca17.json` |
| duplicate-jwks-kids | PASS | JWKS_LOAD | `receipts/att-64194aa1ce3b.json` |
| malformed-ec-coords | PASS | JWKS_LOAD | `receipts/att-3e787437d420.json` |
| wrong-curve | PASS | JWKS_LOAD | `receipts/att-5f7840df1f9e.json` |
| empty-jwks | PASS | JWKS_LOAD | `receipts/att-73b02e768038.json` |
| unreachable-jwks | PASS | JWKS_FETCH | `receipts/att-7f5a5801c7bc.json` |
| key-rotation | PASS | — | `receipts/att-f89470f5bfd1.json` |
| stale-jwks | PASS | KID | `receipts/att-56ea3ca8e41f.json` |
| att-result-false | PASS | SUPPORT,POLICY | `receipts/att-2a1227352e0e.json` |
| unauthorized-action | PASS | POLICY | `receipts/att-d5d5ee2b8639.json` |
| r020-triple-split | PASS | POLICY | `receipts/att-5a66e66aacfe.json` |
| digest-mismatch | PASS | DIGEST_PIN | `receipts/att-72eb2caca75a.json` |
| digest-match | PASS | — | `receipts/att-8a52dc2e0a35.json` |
| spiffe-wrong-audience | PASS | NONCE | `receipts/att-0481267d3dac.json` |
| spiffe-wrong-trust-domain | PASS | ISSUER | `receipts/att-c9580c44e9e9.json` |
| in-toto-statement-shape | PASS | — | `receipts/att-18f93e2d876a.json` |
| unpinned-attacker-key | PASS | KID | `receipts/att-0a20e82b01f1.json` |
<!-- LIFECYCLE-BATTERY -->


## Identity lifecycle battery (identity_lifecycle.py)

**36/36 passed** (fixed test time; pure-Python ES384). Every transition receipted; module never emits an authorized verdict (negative capability, source-scanned + per-receipt asserted).

| attack | result | expected failure | receipt |
|---|---|---|---|
| green-full-lifecycle | PASS | — | `receipts/id-7f208bb42af2.json` |
| green-delegation-chain | PASS | — | `receipts/id-522c4dd5346f.json` |
| green-vouch-recovery | PASS | — | `receipts/id-ae5af061d5a8.json` |
| compromised-key-use | PASS | KEY_STATUS | `receipts/id-24f68f0fee34.json` |
| compromised-chain-taint | PASS | CHAIN_TAINT | `receipts/id-e247baa317cf.json` |
| revoked-then-used | PASS | KEY_USABLE | `receipts/id-e01a5fc9a937.json` |
| rotated-key-use | PASS | KEY_USABLE | `receipts/id-0dfd89081f6e.json` |
| delegation-scope-violation | PASS | SCOPE | `receipts/id-31b57cab3994.json` |
| attenuation-escape | PASS | ATTENUATION | `receipts/id-eed20dab8148.json` |
| rotation-no-proof | PASS | ROTATION_PROOF | `receipts/id-8da63177b1b8.json` |
| self-asserted-recovery | PASS | PATH_PREREGISTERED | `receipts/id-04900a6501d3.json` |
| kyc-root-smuggle | PASS | ROOT_POLICY | `receipts/id-e09b275212a7.json` |
| govt-id-root | PASS | ROOT_POLICY | `receipts/id-dcc2a9e332e6.json` |
| bank-kyc-root | PASS | ROOT_POLICY | `receipts/id-a6f23f18e172.json` |
| phone-root | PASS | ROOT_POLICY | `receipts/id-6950df8ae2e5.json` |
| phone-did-root | PASS | ROOT_FORMAT | `receipts/id-2ed5c9da78a3.json` |
| did-web-root | PASS | ROOT_FORMAT | `receipts/id-e1a45393b8ff.json` |
| did-ion-root | PASS | ROOT_FORMAT | `receipts/id-75a144421f43.json` |
| oidc-email-root-labeled | PASS | — | `receipts/id-ab6fd384ae0a.json` |
| oidc-email-cannot-rotate | PASS | KEY_STATE | `receipts/id-09b13832b9e5.json` |
| unlabeled-root-rejected | PASS | ROOT_POLICY | `receipts/id-f6dba88c52d4.json` |
| unknown-label-rejected | PASS | ROOT_POLICY | `receipts/id-35869e87c0e1.json` |
| label-kind-mismatch-rejected | PASS | ROOT_POLICY | `receipts/id-5b0ec18bdafc.json` |
| email-didkey-label-rejected | PASS | ROOT_POLICY | `receipts/id-04b4115a99e4.json` |
| forbidden-path-direct-refused | PASS | ROOT_PATH | `receipts/id-synthetic-path-refused.json` |
| kyc-marker-in-extra-rejected | PASS | ROOT_POLICY | `receipts/id-cb7e7cefe31a.json` |
| didkey-didjwk-path-both | PASS | — | `receipts/id-synthetic-path-both.json` |
| expired-delegation-use | PASS | FRESHNESS | `receipts/id-c31d03b88493.json` |
| cross-subject-replay | PASS | SUBJECT_BIND | `receipts/id-f5a32bfb4df0.json` |
| tampered-delegation | PASS | SIGNATURE | `receipts/id-e5fe8ef62e7b.json` |
| taint-propagation | PASS | PARENT | `receipts/id-84134a0ee5d5.json` |
| terminated-identity | PASS | IDENTITY | `receipts/id-014fe48de2fe.json` |
| no-proof-birth | PASS | POSSESSION | `receipts/id-c6e74c199343.json` |
| double-birth | PASS | UNIQUENESS | `receipts/id-a291938bc355.json` |
| negative-capability-source-scan | PASS | — | `receipts/id-e3deaf929445.json` |
| receipt-verify-spotcheck | PASS | — | `receipts/id-e3deaf929445.json` |
