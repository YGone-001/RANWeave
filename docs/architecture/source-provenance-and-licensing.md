# Source provenance and licensing boundary

Audit date: 2026-12-11. Baseline `1fe0cc74` (develop).

The repository is a dual-RAT simulator with owner-authored LTE, platform,
tooling and documentation work, plus NR code that follows an earlier upstream
5G simulator implementation. The exact upstream identity, commit lineage and
per-file provenance are retained in the owner's local, non-published evidence
records; this tracked document states the current boundary without relying on
a former product name.

## Classification

| Component | Classification | Boundary |
|---|---|---|
| `src/nr/` | MIXED_PROVENANCE | NR protocol code follows an earlier upstream 5G simulator; later owner changes cover dual-RAT integration, QoS handoff, SDAP/DRB composition, evidence tooling and fixes. |
| `src/lte/`, `src/platform/` | MIXED_PROVENANCE | Repository additions; some files inherited an earlier file-header template, now removed. |
| `src/lib/`, `src/utils/`, `src/apps/` | MIXED_PROVENANCE | Shared infrastructure and entrypoints with owner changes. |
| `src/asn/` | GENERATED_CODE | Generated from 3GPP ASN.1 specifications; specification-derived, not independently authored. |
| `src/ext/` | THIRD_PARTY | Vendored libraries with their own licenses and notices, retained in the component files. |
| `tools/`, `test/`, `docs/`, `assets/` | OWNER_AUTHORED / MIXED | Harnesses, tests and branding are owner-authored; code copied or derived from the upstream implementation remains mixed provenance. |

## Legal notices

- The owner directs this repository to be an internal, non-commercial,
  secondary-development tree. The root `LICENSE` file was removed and no
  project-level open-source license is offered.
- Third-party license texts and copyright headers under `src/ext` are retained;
  full texts live beside each component and are indexed by
  `THIRD_PARTY_NOTICES.md`.
- srsRAN 4G reference material and fixtures retain their AGPL-3.0-or-later
  attribution.
- Earlier upstream file banners were removed at the owner's instruction.
  Removal of a name does not transfer copyright or extinguish third-party
  license obligations.

## Licensing status

`PROJECT_LICENSE = NONE (internal, non-commercial use)`.

`THIRD_PARTY_LICENSE_OBLIGATIONS = PRESERVED`.

Renaming the product, removing former banners and reinitializing Git history do
not change authorship or third-party license rights. No new project license is
added; third-party components and references remain subject to their own
terms.
