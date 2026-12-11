# RANWeave source tree and ownership

This record defines RAT ownership in the source tree, the build targets each
directory owns, and the rules for adding modules. It describes the tree after
the RAT-oriented reorganization, the extraction of RAT-neutral Linux TUN
services and the extraction of shared LTE PLMN identity; generated ASN.1 code
and protocol behaviour were not changed by these moves.

## Layout

```text
src/
├── apps/
│   ├── nr-gnb/main.cpp
│   ├── nr-ue/main.cpp
│   ├── nr-cli/main.cpp
│   ├── lte-enb/main.cpp
│   └── lte-ue/main.cpp
├── nr/
│   ├── common/
│   │   ├── bearer/          NR SRB0/SRB1 runtime and RRC activation helpers
│   │   ├── pdcp/            NR PDCP wire codec and directional entities
│   │   └── security/        Isolated NR AS KDF, NEA2 and NIA2
│   ├── gnb/                 NR gNodeB: app, gtp, ngap, rls, rrc, sctp
│   └── ue/                  NR UE: app, nas, rls, rrc, tun
├── lte/
│   ├── enb/                 LTE eNB: S1AP, NAS pass-through, E-RAB, S1-U
│   ├── ue/                  LTE UE: NAS/ESM, PDCP, RLC, DRB, TUN
│   └── common/
│       ├── identity/        PLMN representation and TBCD codec (lte-identity)
│       ├── rrc/             TS 36.331 UPER codec
│       ├── rrc-runtime/     Uu transport, RLC AM, SRB1, DRB runtime
│       ├── security/        TS 33.401 AS key hierarchy and PDCP security
│       ├── radio-link/      LTE simulated-radio framing used by both sides
│       ├── user-plane/      LTE IP adapter and legacy IPv4 validation
│       └── tft/             Traffic Flow Template decoding and classification
├── asn/
│   ├── asn1c/               ASN.1 runtime
│   ├── ngap/                generated NGAP codec
│   ├── rrc/                 generated NR RRC codec
│   └── lte-rrc/             generated LTE RRC codec
├── platform/ip/             RAT-neutral bounded IP and address handling
├── platform/qos/            RAT-neutral rate policies and atomic token accounting
├── platform/tun/            RAT-neutral Linux TUN services
├── lib/                     shared protocol and platform libraries
├── utils/                   configuration, logging, utility code
├── ext/                     vendored third-party libraries
└── integrations/devbnd/     LD_PRELOAD developer binder
```

## RAT ownership

### 5G NR

- `src/nr/gnb/` owns the NR gNodeB and builds the `gnb` library.
- `src/nr/ue/` owns the NR UE and builds the `ue` library.
- `src/apps/nr-gnb`, `nr-ue` and `nr-cli` own only process entrypoints.
- NR protocol state machines stay in `src/nr/`; they are not merged with LTE
  code.

### LTE

- `src/lte/enb/` owns the LTE eNB and builds `lte-enb-lib`.
- `src/lte/ue/` owns the LTE UE and builds `lte-ue-lib`.
- `src/lte/common/` owns components actually used by both LTE sides:
  - `identity/` builds `lte-identity`;
  - `rrc/` builds `lte-rrc`;
  - `rrc-runtime/` builds `lte-rrc-runtime`;
  - `security/` builds `lte-security`;
  - `radio-link/` builds `lte-radio-link`;
  - `user-plane/` builds `lte-user-plane-common`;
  - `tft/` builds `lte-tft`.
- `src/apps/lte-enb` and `src/apps/lte-ue` own only process entrypoints.

### Platform

- `src/platform/ip/` owns bounded packet validation, session address
  decoding and IPv6 Router Advertisement checks. `ip-platform` has no
  LTE, NR or OS dependency.
- `src/platform/qos/` builds `qos-platform` and owns the rate/burst representation,
  directional buckets, and atomic admission; RAT owners select and install policies.
- `src/platform/tun/` owns Linux TUN device creation and configuration,
  interface and namespace naming, the injectable system environment, and
  namespace ownership and cleanup.
- It builds `tun-platform` and uses `ip-platform`, `utils` and the platform thread
  library. It does not include NR or LTE headers and holds no RAT state.

`lte/ue/radio_link` was removed as an ownership anomaly: the file was stored
under the UE directory but compiled as a library used by both eNB and UE. It now
lives in `lte/common/radio-link/` and keeps the same target and behaviour.

## Build targets

| Target | Sources | Public dependencies |
|---|---|---|
| `gnb` | `src/nr/gnb` | `qos-platform`, `utils`, `common-app`, `common-asn-utils`, `common-sctp`, `common-udp`, `nr-app`, `nr-nas`, `nr-ngap`, `nr-rrc`, `nr-rls`, `asn-ngap`, `asn-rrc` |
| `ue` | `src/nr/ue` | `utils`, `common-app`, `common-asn-utils`, `common-crypto`, `common-udp`, `nr-app`, `nr-nas`, `nr-rrc`, `nr-rls`, `asn-rrc`, `tun-platform` |
| `nr-app` | `src/lib/app/{cli_cmd,monitor,ue_ctl}` | `utils` |
| `nr-ngap` | `src/lib/asn/{ngap,ngap_msg}` | `common-asn-utils`, `asn-ngap`, `utils` |
| `nr-rrc` | `src/lib/asn/rrc`, `src/lib/rrc` | `common-asn-utils`, `asn-rrc`, `utils` |
| `nr-nas` | `src/lib/nas` | `utils` |
| `nr-rls` | `src/lib/rls` | `nr-rrc`, `utils` |
| `nr-rlc` | `src/lib/rlc` | `utils` |
| `nr-security` | `src/nr/common/security` | `common-crypto` |
| `nr-pdcp` | `src/nr/common/pdcp` | `nr-security` |
| `nr-sdap` | `src/nr/common/sdap` | `utils`, `ip-platform` |
| `nr-bearer` | `src/nr/common/bearer` | `nr-pdcp`, `nr-rlc`, `nr-rls`, `nr-rrc`, `nr-sdap` |
| `lte-identity` | `src/lte/common/identity` | none |
| `lte-rrc` | `src/lte/common/rrc` | `asn-lte-rrc`, `asn-asn1c` |
| `lte-security` | `src/lte/common/security` | `common-crypto`, `utils`, `asn-lte-rrc` |
| `lte-rrc-runtime` | `src/lte/common/rrc-runtime` | `asn-lte-rrc`, `lte-security` |
| `lte-radio-link` | `src/lte/common/radio-link` | none |
| `lte-user-plane-common` | `src/lte/common/user-plane` | `ip-platform`, `qos-platform` |
| `lte-tft` | `src/lte/common/tft` | `lte-user-plane-common` |
| `lte-enb-lib` | `src/lte/enb` | `utils`, `common-sctp`, `common-udp`, `lte-identity`, `lte-security`, `lte-rrc-runtime`, `lte-radio-link`, `lte-user-plane-common`, `lte-tft` |
| `lte-ue-lib` | `src/lte/ue` | `utils`, `common-crypto`, `common-udp`, `lte-identity`, `lte-security`, `lte-rrc-runtime`, `lte-radio-link`, `lte-user-plane-common`, `tun-platform`, `lte-tft` |
| `common-crypto` | `src/lib/crypt` | `utils` (`PRIVATE ext`) |
| `common-udp` | `src/lib/udp` | `utils` |
| `common-sctp` | `src/lib/sctp` | `utils` (`PRIVATE sctp`) |
| `common-asn-utils` | `src/lib/asn/utils` | `utils`, `asn-asn1c` |
| `common-app` | `src/lib/app/{base_app,cli_base,proc_table}` | `utils`, `common-udp` |
| `ip-platform` | `src/platform/ip` | No library dependencies |
| `tun-platform` | `src/platform/tun` | `PUBLIC ip-platform`, `PRIVATE utils pthread` |
| `utils` | `src/utils` | `ext` (spdlog, yaml-cpp and platform utilities) |
| `ext` | `src/ext` | vendored libraries |

Executables are `nr-gnb`, `nr-ue`, `nr-cli`, `lte-enb`, `lte-ue` and
`libdevbnd.so`. Their names describe node roles and remain stable.

## Dependency boundary status

Monolithic `common-lib` has been split into RAT-neutral infrastructure
libraries (`common-crypto`, `common-udp`, `common-sctp`, `common-asn-utils`,
`common-app`) and NR-exclusive libraries (`nr-app`, `nr-ngap`, `nr-rrc`,
`nr-nas`, `nr-rls`, `nr-rlc`, `nr-pdcp`, `nr-security`, `nr-sdap`, `nr-bearer`). See
`docs/architecture/library-dependency-boundaries.md` for the complete target
graph and standalone `RANWEAVE_BUILD_LTE` / `RANWEAVE_BUILD_NR` modes:

1. **LTE builds without NR codecs or nodes.** `lte-ue` and `lte-enb` link only
   LTE targets, `common-*`, `tun-platform`, `utils`, `ext`, `asn-lte-rrc` and
   `asn-asn1c`. They no longer link `asn-ngap`, `asn-rrc`, `ue` or `gnb`.
2. **NR builds without LTE codecs or nodes.** `nr-gnb`, `nr-ue` and `nr-cli`
   do not link `asn-lte-rrc` or any `lte-*` library.
3. **`lte-ue-lib` and `lte-enb-lib` remain independent.** Both consume
   `lte-identity` and `lte-*` shared components directly, and both RATs consume
   `tun-platform` independently.

## Platform TUN boundary

```text
              tun-platform
                /      \
               /        \
          NR UE          LTE UE
```

- `tun-platform` owns `AllocateTun`, `ConfigureTun`, `ConfigureIpv6`, `CleanupTun`, naming,
  namespace ownership and the injectable `TunEnvironment`.
- The NR adapter `src/nr/ue/tun/` keeps `TunTask`, NTS delivery, PDU-session
  association, logs and namespace semantics. Its `tun.cpp` calls the platform
  and registers `CleanupAllOwnedNamespaces` through `app::RunAtExit` on the
  first namespaced allocation.
- The LTE adapter `src/lte/ue/tun.{hpp,cpp}` calls the platform directly,
  without a namespace, and keeps its non-blocking descriptor, route, read/write
  and cleanup behaviour.
- Namespace ownership rules are unchanged: only a namespace recorded as
  created here and still identical by device and inode may be deleted; absent,
  unknown, replaced or unowned namespaces are left intact; cleanup consumes
  the record so a repeat is a no-op; a failed delete is reported as a failure.

## LTE shared identity boundary

- `src/lte/common/identity/plmn.{hpp,cpp}` owns `lte::identity::Plmn`,
  `EncodePlmn`, `DecodePlmn` and the narrow `IdentityError`.
- `lte-identity` depends on no target; it includes no S1AP, UE or eNB header.
- LTE UE sources include the identity header directly and contain no eNB
  include or `enb::` symbol.
- `lte-enb-lib` includes identity; `enb::Plmn` aliases the canonical type and
  the inline `lte::enb::s1ap` adapters translate `IdentityError` to
  `CodecError`, preserving S1AP exception behaviour.
- The two MNC lengths, TBCD nibble order, filler nibble, leading zeroes,
  validation and wire bytes are unchanged; identity tests use the existing
  reference vectors.
- The intended target direction is `lte-ue-lib -> lte-identity` and
  `lte-enb-lib -> lte-identity`, with no UE/eNB implementation edge.
- A configure-time CMake gate (`cmake/ArchitectureGate.cmake`) walks
  `LINK_LIBRARIES` and `INTERFACE_LINK_LIBRARIES` (resolving aliases,
  `INTERFACE_LIBRARY`, imported targets and generator expressions) and refuses
  `common-lib`, cross-RAT edges, shared-to-RAT edges, `lte-ue-lib <-> lte-enb-lib`,
  identity-to-node edges and TUN-platform-to-RAT edges. It runs in every
  configure, including CI.

## Test organisation

- `test/nr/` contains NR unit tests.
- `test/lte/` contains LTE unit and integration tests.
- `test/platform/tun/` contains the platform TUN unit tests and a small NR
  adapter regression; the fake environment never creates a real device or
  namespace.
- `test/lte/identity.cpp` covers PLMN bytes, both MNC lengths, leading zeroes,
  malformed input and the eNB adapter compatibility.
- `test/lib/`, `test/utils/` and `test/support/` contain shared harness code.
- `nr-tests` links `utils`, `ext`, `common-*`, `nr-*`, `ue`, `lte-enb-lib`,
  `lte-rrc` and `lte-ue-lib`, and includes `src/asn/lte-rrc` and `src/asn/asn1c`.
- Tests include headers through the tree root (`#include <nr/ue/...>`,
  `#include <lte/...>`), never through a build-directory path.

## Rules for future modules

### RAT-specific modules

- Put a new NR module under `src/nr/gnb/` or `src/nr/ue/`; put a new LTE module
  under `src/lte/enb/`, `src/lte/ue/` or `src/lte/common/`.
- Do not add RAT-specific code to `src/lib/`, `src/utils/` or the other RAT's
  tree.
- Keep the RAT's existing namespace and build-target ownership.

### Shared components

- Add a component to `src/lte/common/` only when both LTE eNB and LTE UE use
  it, or when the protocol specification makes it a shared layer.
- A component shared by NR and LTE belongs in `src/lib/` or
  `src/platform/` only after a dependency audit shows it is genuinely
  RAT-neutral; otherwise keep two implementations.
- Never merge source files or state machines to make directories look
  symmetrical.
- Document a new shared component's owner and dependencies in this record.

### Generated code

- `src/asn/` is generated or hand-maintained protocol code. Do not move or
  rename its files without regenerating and recording the toolchain and
  checksums.
- LTE RRC is UPER; S1AP and NGAP are APER. Do not cross-encode.

### Entrypoints

- An executable entrypoint belongs in `src/apps/<executable>/main.cpp` and
  contains argument parsing and process startup only.
- Executable names, command-line arguments and configuration discovery remain
  stable across layout changes.
