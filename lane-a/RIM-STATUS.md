# RIM Trust-Domain Status (Lane A, 2026-10-06)

## What exists

- **`rim.py`** — RIM declared as a trust domain with status
  `BOUNDARY_UNVERIFIED`. CoRIM/CBOR/COSE shapes recorded as
  `DOCUMENTED_NOT_OBSERVED` (labels with provenance, not decoders).
  Trust anchors explicitly unpinned (`trust_anchor_pinned=False`, no
  bundle in hand). Every RIM-derived claim is capped at `CLAIMED` by
  `classify_rim_derived_claim()` + `assert_never_established()` — a
  source-level test proves no code path in `rim.py` can emit
  `ESTABLISHED`/`AUTHORIZED`.
- **Specimen-ingest hook** (`ingest_specimen`) — documented interface for
  a future NVAT-SDK-derived RIM bundle. Current behavior is the negative
  capability: malformed input → `RIM_MALFORMED_BUNDLE`; no pinned anchor
  → `RIM_NO_TRUST_ANCHOR` ("no trust anchor configured"); a
  hypothetically-anchored call → `RimNotImplemented` (refuses to fake
  validation). Every rejection writes a receipt (INV4).
- **Rotation/absence semantics** — `diff_rim_bundle_sets()` diffs bundle-id
  *sets* (never decodes bundles) into explicit `RimBundleTransition`
  records, mirroring the JWKS `KeySetTransition` pattern. `None` = absence
  (removed everything / added from nothing). `RimAdapter` holds config +
  current id set, receipts every transition.
- **Receipt fields** (`rim_receipt_fields`, wired into `verdict_receipt`
  via optional `rim_ref=(rim_bundle_id, rim_measurement_ref)` on the NRAS
  adapter path) — ids are caller-declared (CLAIMED); carries the
  `does_not_establish` honesty text: *"RIM validation is NRAS-absorbed and
  unverified here... This lane performs no CoRIM/CBOR/COSE validation and
  holds no pinned RIM trust anchor."*
- **Tests**: 29 RIM tests, all green (56/56 total with the pre-existing 27).
- **Receipts**: live-run rejection, transition, and reference-field
  receipts in `receipts/rim-*.json`.

## What remains — dedicated NVAT-SDK lane (needs Zackary's call)

RIM-VERDICT.md already recommended this; this lane deliberately stops at
the boundary. The dedicated lane would need, in order:

1. **Documented client**: the NVAT SDK as the fetch path (SECONDARY source
   says SDK-mode fetch is the only attested path; direct REST was 403 on
   probed paths and is unmapped).
2. **Pinned trust anchors**: an actual RIM trust-anchor bundle in hand,
   with its sha256 pinned in config — the anchor `ingest_specimen` is
   waiting for.
3. **CoRIM/CBOR/COSE validation machinery**: decode + signature-chain
   validation — a second trust domain's worth of code, built and tested in
   that lane, not smuggled into Lane A.
4. **Claim promotion policy**: what a validated bundle may establish
   (e.g. `ESTABLISHED:RIM_MEASUREMENT`?) — a sovereign policy decision,
   not this lane's call.

Until Zackary approves the lane, RIM stays `BOUNDARY_UNVERIFIED` here and
RIM validation stays NRAS-absorbed (SECONDARY claim, unverified in this
lane).
