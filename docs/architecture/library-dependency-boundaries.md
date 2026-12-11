# RANWeave library dependency boundaries

This record defines the CMake target boundaries between shared infrastructure,
5G NR protocol/node libraries and LTE protocol/node libraries after retiring
monolithic `common-lib`.

## Final target ownership

### RAT-neutral shared infrastructure

| Target | Sources (`src/lib/...` or `src/...`) | Public / private dependencies | Consumers |
|---|---|---|---|
| `utils` | `src/utils/` | `ext` | all first-party targets |
| `ip-platform` | `src/platform/ip/` | No library dependencies | `tun-platform`, `gnb`, `nr-bearer`, `lte-user-plane-common` |
| `qos-platform` | `src/platform/qos/` | No library dependencies | `gnb`, `lte-user-plane-common` |
| `tun-platform` | `src/platform/tun/` | `PUBLIC ip-platform`, `PRIVATE utils pthread` | `ue`, `lte-ue-lib` |
| `common-crypto` | `src/lib/crypt/*.{hpp,cpp}` | `PUBLIC utils`, `PRIVATE ext` | `lte-security`, `lte-ue-lib`, `ue`, `nr-security`, `nr-tests`, peer tools |
| `common-udp` | `src/lib/udp/*.{hpp,cpp}` | `PUBLIC utils` | `common-app`, `lte-enb-lib`, `lte-ue-lib`, `gnb`, `ue`, `nr-tests`, SGW peer, offline measurement tools |
| `common-sctp` | `src/lib/sctp/*.{hpp,cpp}` | `PUBLIC utils`, `PRIVATE sctp` | `lte-enb-lib`, `gnb`, `nr-tests` |
| `common-asn-utils` | `src/lib/asn/utils.{hpp,cpp}` | `PUBLIC utils asn-asn1c` | `nr-ngap`, `nr-rrc`, `gnb`, `ue`, `nr-tests` |
| `common-app` | `src/lib/app/{base_app,cli_base,proc_table}.{hpp,cpp}` | `PUBLIC utils common-udp` | `nr-gnb`, `nr-ue`, `nr-cli`, `gnb`, `ue`, `nr-tests` |

### 5G NR protocol and node targets (`RANWEAVE_BUILD_NR=ON`)

| Target | Sources | Public dependencies |
|---|---|---|
| `nr-app` | `src/lib/app/{cli_cmd,monitor,ue_ctl}.{hpp,cpp}` | `utils` |
| `nr-ngap` | `src/lib/asn/{ngap.cpp,ngap.hpp,ngap_msg.hpp}` | `common-asn-utils`, `asn-ngap`, `utils` |
| `nr-rrc` | `src/lib/asn/rrc.{hpp,cpp}`, `src/lib/rrc/{rrc,encode}.{hpp,cpp}` | `common-asn-utils`, `asn-rrc`, `utils` |
| `nr-nas` | `src/lib/nas/*.{hpp,cpp}` | `utils` |
| `nr-rls` | `src/lib/rls/{rls_base,rls_pdu}.{hpp,cpp}` | `nr-rrc`, `utils` |
| `nr-rlc` | `src/lib/rlc/*.{hpp,cpp}` | `utils` |
| `nr-security` | `src/nr/common/security/*.{hpp,cpp}` | `PRIVATE common-crypto` |
| `nr-pdcp` | `src/nr/common/pdcp/*.{hpp,cpp}` | `PUBLIC nr-security` |
| `nr-sdap` | `src/nr/common/sdap/*.{hpp,cpp}` | `PUBLIC utils ip-platform` |
| `nr-bearer` | `src/nr/common/bearer/*.{hpp,cpp}` | `PUBLIC nr-pdcp nr-rlc nr-rls nr-rrc nr-sdap`, `PRIVATE common-crypto` |
| `gnb` | `src/nr/gnb/` | `qos-platform`, `utils`, `common-app`, `common-asn-utils`, `common-sctp`, `common-udp`, `nr-app`, `nr-nas`, `nr-ngap`, `nr-rrc`, `nr-rls`, `asn-ngap`, `asn-rrc` |
| `ue` | `src/nr/ue/` | `utils`, `common-app`, `common-asn-utils`, `common-crypto`, `common-udp`, `nr-app`, `nr-nas`, `nr-rrc`, `nr-rls`, `asn-rrc`, `tun-platform` |

Note: `gnb` links `nr-nas` because `nr::gnb::extractSliceInfoAndModifyPdu` reads and modifies plain Initial NAS Registration PDUs; it does not link the NR `ue` node implementation.

### LTE protocol and node targets (`RANWEAVE_BUILD_LTE=ON`)

| Target | Sources | Public dependencies |
|---|---|---|
| `lte-identity` | `src/lte/common/identity/` | none |
| `lte-user-plane-common` | `src/lte/common/user-plane/` | `ip-platform`, `qos-platform` |
| `lte-tft` | `src/lte/common/tft/` | `lte-user-plane-common` |
| `lte-radio-link` | `src/lte/common/radio-link/` | none |
| `lte-rrc` | `src/lte/common/rrc/` | `asn-lte-rrc`, `asn-asn1c` |
| `lte-security` | `src/lte/common/security/` | `common-crypto`, `utils`, `asn-lte-rrc` |
| `lte-rrc-runtime` | `src/lte/common/rrc-runtime/` | `asn-lte-rrc`, `lte-security` |
| `lte-enb-lib` | `src/lte/enb/` | `utils`, `common-sctp`, `common-udp`, `lte-identity`, `lte-security`, `lte-rrc-runtime`, `lte-radio-link`, `lte-user-plane-common`, `lte-tft` |
| `lte-ue-lib` | `src/lte/ue/` | `utils`, `common-crypto`, `common-udp`, `lte-identity`, `lte-security`, `lte-rrc-runtime`, `lte-radio-link`, `lte-user-plane-common`, `tun-platform`, `lte-tft` |

## Actual dependency graph

```text
LTE: lte-ue  -> lte-ue-lib  -> {utils, common-crypto, common-udp, lte-identity, lte-security, lte-rrc-runtime, lte-radio-link, lte-user-plane-common, tun-platform, lte-tft}
     lte-enb -> lte-enb-lib -> {utils, common-sctp, common-udp, lte-identity, lte-security, lte-rrc-runtime, lte-radio-link, lte-user-plane-common, lte-tft}

NR:  nr-gnb  -> {gnb, common-app, nr-app}
     nr-ue   -> {ue,  common-app, nr-app}
     nr-cli  -> {common-app, utils}
```

## Independent RAT build commands

Both `RANWEAVE_BUILD_LTE` and `RANWEAVE_BUILD_NR` default to `ON` (combined build with `nr-tests`). Standalone single-RAT production builds:

```bash
# LTE-only (builds lte-enb, lte-ue, libdevbnd.so without configuring NR codecs or nodes)
cmake -S . -B /tmp/build-lte -DCMAKE_BUILD_TYPE=Release -DRANWEAVE_BUILD_LTE=ON -DRANWEAVE_BUILD_NR=OFF
cmake --build /tmp/build-lte --parallel

# NR-only (builds nr-gnb, nr-ue, nr-cli, libdevbnd.so without configuring LTE codecs or nodes)
cmake -S . -B /tmp/build-nr -DCMAKE_BUILD_TYPE=Release -DRANWEAVE_BUILD_LTE=OFF -DRANWEAVE_BUILD_NR=ON
cmake --build /tmp/build-nr --parallel
```

The combined `nr-tests` executable exercises both RATs and is built only when both `RANWEAVE_BUILD_LTE=ON` and `RANWEAVE_BUILD_NR=ON`.

## Architecture gate rules

`cmake/ArchitectureGate.cmake` (`ranweave_require_no_target_dependency`) runs on every CMake configure, resolving `ALIASED_TARGET`, handling `INTERFACE_LIBRARY` and imported targets, unwrapping generator expressions (including `$<LINK_ONLY:...>`), and skipping disabled RAT roots safely:

- Monolithic `common-lib` must not exist.
- Shared infrastructure (`utils`, `ip-platform`, `qos-platform`, `tun-platform`, `common-crypto`, `common-udp`, `common-sctp`, `common-asn-utils`, `common-app`) must not depend on any NR or LTE target.
- LTE targets must not depend on NR node or NR protocol/codec targets (`gnb`, `ue`, `asn-ngap`, `asn-rrc`, `nr-*`).
- NR targets must not depend on LTE node or LTE protocol/codec targets (`lte-*`, `asn-lte-rrc`).
- `nr-cli` must not depend on `gnb`, `ue`, `asn-ngap`, `asn-rrc`, `nr-ngap`, `nr-rrc`, `nr-nas`, `nr-rls`, `nr-rlc`, `nr-pdcp`, `nr-security`, `nr-sdap`, or `nr-bearer`.
- `nr-bearer`, `nr-rlc`, `nr-pdcp`, `nr-sdap` and `nr-security` cannot depend on
  complete NR nodes. UE and gNB RRC consume `nr-bearer` for signaling and full-profile data.
  `nr-pdcp` and `nr-security` remain independent of `nr-rlc`.
- Intra-LTE isolation: `lte-ue`/`lte-ue-lib` -/-> `lte-enb-lib`; `lte-enb`/`lte-enb-lib` -/-> `lte-ue-lib`; `lte-identity` -/-> `lte-ue-lib`, `lte-enb-lib`, `asn-lte-rrc`.

Python regression tests for the gate itself live in `tools/tests/test_architecture_gate.py`.

## Compatibility target policy and remaining coupling

Monolithic `common-lib` has been removed permanently rather than retained as an umbrella compatibility target. Physical source paths under `src/lib/` remain unchanged (`src/` is on the include search path so `#include <lib/...>` resolves directly).

Remaining shared dependencies at the bottom of the stack are justified and RAT-neutral:

- `asn-asn1c`: generic ASN.1 C runtime shared by `common-asn-utils` and `lte-rrc`.
- `utils` and `ext`: logging, octet/bit containers, configuration parsing, and third-party cryptographic/YAML/test primitives.
- `devbnd`: `LD_PRELOAD` interface binder, RAT-neutral.

## Rules for future shared modules

1. Place a module in `common-*` only if every file in the target is genuinely RAT-neutral and depends on neither RAT's generated ASN.1 codecs (`asn-ngap`, `asn-rrc`, `asn-lte-rrc`) nor RAT node types (`nr::`, `lte::`).
2. Never add `GLOB_RECURSE` across mixed-RAT subdirectories in `src/lib/`; list sources explicitly per target so no translation unit belongs to multiple archives.
3. Update `RANWEAVE_COVERAGE` in root `CMakeLists.txt` whenever a first-party library is added or renamed.
