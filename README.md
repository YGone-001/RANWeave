<p align="center">
  <img
    src="docs/assets/branding/ranweave-banner.svg"
    alt="RANWeave — LTE + 5G NR. Two RATs. One Platform."
    width="850"
  />
</p>

# RANWeave

**Unified Radio Access Network Simulation Platform**

*Two RATs. One Platform.*

Official repository: <https://github.com/YGone-001/RANWeave>

RANWeave is a unified LTE and 5G NR radio access network simulation platform
designed for core network interoperability testing, protocol validation,
protected user-plane verification, and telecommunications system development.

RANWeave simulates the radio interface in software: NR uses the Radio Link
Simulation (RLS) transport over UDP and LTE uses a simulated Uu transport over
UDP. It does not implement a physical layer, RF scheduling or channel coding.

<p align="center">
  <img src="docs/assets/branding/ranweave-logo.svg" alt="RANWeave logo" width="140" />
</p>

## Overview

- One repository with two explicit RAT owners: `src/nr/` and `src/lte/`, each
  with its own protocol implementations, state machines and bearers.
- Production-shaped control and user planes where the path is claimed:
  SCTP/S1AP/NGAP signalling, EPS/5GS NAS, PDCP, RLC, SDAP and GTP-U.
- Real EPC and 5GC interoperability with deterministic isolated fixtures for
  every supported path.
- Evidence-driven: a capability is marked accepted only after source, tests and
  the applicable isolated or real-core run exist.

## Key features

- Independent LTE eNB/UE and 5G NR gNB/UE stacks with a shared, RAT-neutral
  platform for IP, TUN, QoS accounting and infrastructure.
- EPS Attach/Detach/Service Request, default and dedicated bearers, TFT and
  E-RAB setup/modify/release; 5GS registration, PDU session lifecycle and
  multiple sessions; NR CM-IDLE access release with PDU-session retention,
  UL/Paging-triggered Service Request restoration, and protected periodic and
  TAI-change Registration Update with TAI-list refresh.
- PDCP and RLC transport for signaling and data; Profile 2 adds protected
  DRB12/AM12 with SDAP.
- NAS and AS security: EPS AKA, 5G-AKA, EIA/EEA and NIA/NEA, including
  protected NR user-plane profiles.
- Layered QoS: UE-AMBR, APN-AMBR, Session-AMBR, GBR bearer parameters and MBR
  enforcement with an evidence-integrity toolchain.
- IPv4, IPv6 and IPv4v6 inner user planes over IPv4 GTP-U, with real Linux TUN
  interfaces.
- Bounded lifecycle, soak and fault-recovery harnesses for both RATs.

## Supported radio access technologies

| RAT | Access node | UE | Radio transport | Core interface |
|---|---|---|---|---|
| 5G NR | `nr-gnb` | `nr-ue` | simulated RLS over UDP | NGAP over SCTP to an AMF |
| LTE | `lte-enb` | `lte-ue` | simulated Uu over UDP | S1AP over SCTP to an MME, S1-U GTP-U |

## 5G NR gNB and UE

The NR path provides a 5G SA gNB and UE with RRC, NAS, NGAP, PDU sessions and
GTP-U user plane. Its behaviour follows the earlier upstream implementation.
The NR radio interface is simulated over UDP; physical-layer behaviour is not
modelled.

## LTE eNB and UE

The LTE path provides:

- S1-MME over real SCTP with S1AP, including Initial Context Setup, E-RAB
  setup, paging, UE context release and S1 handover message handling.
- NAS EPS procedures: Attach, Detach, Service Request, EPS AKA and NAS
  security.
- Default and dedicated EPS bearers, TFT-based uplink selection and ordered
  restoration after ECM-IDLE.
- DRB user plane over PDCP DRB12 and LTE RLC AM, with S1-U GTP-U and a real
  Linux TUN at the UE.
- Simulated Uu transport for RRC and user-plane frames between `lte-enb` and
  `lte-ue`.

The LTE path has been exercised against Open5GS with production binaries.
Connected-mode S1 handover, live-radio execution and live handover security
remain deferred; see the capability truth in `AGENTS.md`.

## Current implementation status

The [NR deterministic integration guide](docs/operations/nr-deterministic-integration-testing.md)
reproduces the isolated production-process profile. The
[real 5GC lab qualification](docs/operations/nr-open5gs-interoperability.md)
covers legacy, SRB-aware and full bearer-aware IPv4, and — after an authorized
SMF CP-to-UP QER correction — IPv6 and IPv4v6. The protected profile requires
explicit core UP Security Indication and has verified same-context session
recreation and two sessions using one authorized DNN.

| Area | Status | Notes |
|---|---|---|
| NR gNB/UE core procedures | Deterministically verified with production processes | Initial registration, 5G-AKA with NIA2/NEA2, and IPv4, IPv6 and IPv4v6 PDU session setup and release with isolated test peers |
| NR CM-IDLE and Service Request restoration | Isolated production processes verified; real-core trigger blocked | Access release retains the PDU session and TUN; UL-triggered and Paging-triggered Service Request restore the protected DRB; ten same-session cycles and timeout/reject negatives pass. Real-core access-release/Paging triggers remain `BLOCKED_AUTHORIZATION`. |
| NR Registration Update | Isolated periodic 3/3 and mobility 3/3; real-core trigger blocked | T3512 periodic and TAI-change mobility requests carry the current ngKSI/TSC and NAS COUNT; TAI-list refresh, in-list no-update, T3511/T3502/T3346 backoff and PDU-session retention pass. Real-core triggers remain `BLOCKED_AUTHORIZATION`. |
| NR user plane (TUN, N3 GTP-U and N6) | Real 5GC IPv4, IPv6 and IPv4v6 verified | Legacy and SRB-aware profiles carry raw IPv4. `rlsFullBearer: true` on both nodes enables [RRC-configured DRB12/AM12 with SDAP and NEA2/NIA2](docs/user-plane/nr-protected-user-plane.md). Real IPv6/IPv4v6 forwarding, SLAAC over the RA and sibling continuity through release and recreation are verified; synthetic fixtures add independent crypto and stale-traffic checks. |
| NR RLC engine | Deterministically verified in isolation | TM, UM with 6/12-bit SN and AM with 12/18-bit SN. Supported wire formats, timers, segmentation and recovery are covered in `nr-tests` |
| NR PDCP and AS security foundation | Deterministically verified in isolation | SRB12, DRB12 and DRB18 with initial key derivation and NEA2/NIA2 |
| NR signaling bearers and initial RRC AS security | Multiprocess verified in the opt-in bearer-aware RLS profile | SRB0 with RLC TM; SRB1 with PDCP12 and RLC AM12; real SecurityModeCommand/Complete using NEA2/NIA2 |
| NR PDCP/RLC composition | Deterministically verified in isolation | Bidirectional AM, UM loss and reordering, protected retransmission, backpressure and generation fencing |
| LTE Attach/Detach/Service Request over SRB1 | Real EPC IPv4 Attach and Detach verified | Current live regression covers the production simulated Uu path. Service Request has separate multiprocess evidence. |
| LTE default and dedicated bearers | Multiprocess verified | Protected NAS and E-RAB Modify exercise TFT changes, S1-U replacement and continuity on IPv4 and IPv4v6. |
| LTE and NR rate enforcement | Real-core hierarchical QoS qualified | LTE non-GBR UE-AMBR, APN-AMBR and dedicated GBR MBR; NR Profile 2 atomic UE/PSI admission. Real EPC GBR/MBR on a dedicated bearer and real 5GC shared Session-AMBR (default + dynamic QFI) and shared UE-AMBR (two PDU sessions) are qualified with bounded traffic; see [harness](docs/operations/hierarchical-qos-acceptance-harness.md). |
| NR QoS flow modification | Multiprocess verified (Profile 2) | One added non-GBR QFI shares the established DRB. Protected NAS, RRC and NGAP cover add, update and release. |
| LTE DRB user plane (PDCP/RLC AM/GTP-U/TUN) | Real EPC IPv4, IPv6 and IPv4v6 verified | Simulated Uu and IPv4 S1-U. The lab IPv6 prefix is acquired over the bearer and routed within the lab. |
| LTE ECM-IDLE paging restoration | Accepted (multi-process/privileged) | PCCH paging and Service Request are verified in the isolated production Uu path; a live-EPC idle-release cycle is not part of the accepted record. |
| LTE 512-UE isolated scalability | Accepted (historical SHA) | 512 UEs online on a private isolated EPC at `5fe0334f` (concurrency gate 64 active, 70.2 Mbps at 8 active). A separate legacy-radio, registration-only 512 record against the shared EPC has no date/SHA and is not merged with this result. |
| LTE S1 handover (isolated simulator) | Implemented, bounded | Stops at the isolated core-path boundary |
| Live S1 handover with a real MME/eNB | Deferred | Capability flags remain false |
| AS security mode activation in a live carrier | Partial | Codec and procedure present; no live RRC carrier |
| Single-UE 1 Gbps | Not achieved | Legacy shared-EPC TCP/4-stream UL4/DL4 reached 941/947 Mbps with different EPC builds and host socket buffers (PGW-U ceiling); the Uu+PDCP+RLC isolated result is a 10 s, SRTT/TUN-limited 144/154 Mbps diagnostic. Neither is a current-SHA full-stack 1 Gbps claim. |
| UE TUN scheduling runtime validation | Deferred | Blocked on host co-tenancy, not hardware capacity |
| Physical layer | Not implemented | Radio is simulated, never RF |

The [dual-RAT real-core acceptance record](docs/operations/dual-rat-real-core-acceptance.md)
records the current qualified profiles and open gates. The
[dual-stack user-plane record](docs/user-plane/dual-rat-ipv6-user-plane.md)
describes the production IPv6/IPv4v6 profile.

## Architecture overview

```text
src/
├── apps/                 Executable entrypoints
│   ├── nr-gnb/           nr-gnb
│   ├── nr-ue/            nr-ue
│   ├── nr-cli/           nr-cli
│   ├── lte-enb/          lte-enb
│   └── lte-ue/           lte-ue
├── nr/                   5G NR implementation
│   ├── gnb/
│   └── ue/
├── lte/                  LTE implementation
│   ├── enb/
│   ├── ue/
│   └── common/           Identity, RRC, RRC runtime, security, radio link, user plane, TFT
├── asn/                  Generated and hand-maintained ASN.1 codecs
├── lib/                  Shared RAT-neutral infra (`common-*`) and NR libs (`nr-*`)
├── utils/                Configuration, logging, utility code
├── ext/                  Vendored third-party libraries
└── integrations/devbnd/  Developer binder integration
```

`docs/architecture/source-tree.md` records ownership, dependencies and the rules
for adding RAT-specific or shared modules.

## Build prerequisites

- CMake 3.17 or newer.
- A C++17 compiler (GCC or Clang).
- `libsctp` development headers.
- Linux for SCTP, TUN and the privileged integration tests.
- Optional: `iproute2`, `tcpdump` and `iperf3` for the network acceptance tests.

## Build instructions

```bash
make build
make test
```

`make build` produces the run binaries under `build/`:

- `nr-gnb`, `nr-ue`, `nr-cli`
- `lte-enb`, `lte-ue`
- `libdevbnd.so`

A direct CMake build is also supported:

```bash
cmake -S . -B cmake-build-release -DCMAKE_BUILD_TYPE=Release
cmake --build cmake-build-release --parallel
```

Build options:

- `RANWEAVE_BUILD_LTE=ON|OFF` and `RANWEAVE_BUILD_NR=ON|OFF` select which RAT
  stacks and executables are built (both `ON` by default; `nr-tests` requires both).
- `RANWEAVE_SANITIZE=address,undefined` builds with sanitizers.
- `RANWEAVE_COVERAGE=ON` instruments the first-party libraries for coverage.
- Only the canonical `RANWEAVE_*` option names are supported; legacy build
  aliases were removed.

## Configuration

Example configurations live in `config/`. LTE and NR applications read YAML
files passed with `-c`. Private laboratory configurations use
`config/*.local.yaml`; they are git-ignored and must never be committed.

Typical runs:

```bash
./build/nr-gnb -c config/open5gs-gnb.yaml
./build/nr-ue  -c config/open5gs-ue.yaml
./build/lte-enb -c config/open5gs-lte-enb.yaml
./build/lte-ue  -c config/open5gs-lte-ue.yaml
```

## Executable descriptions

| Executable | Role |
|---|---|
| `nr-gnb` | 5G NR gNodeB with NGAP, RRC and GTP-U |
| `nr-ue` | 5G NR UE with NAS, RRC and a TUN interface |
| `nr-cli` | Command-line control of running NR nodes |
| `lte-enb` | LTE eNB with S1AP, NAS pass-through, E-RAB and S1-U |
| `lte-ue` | LTE UE with NAS/ESM, PDCP, RLC AM, DRB and a TUN interface |
| `libdevbnd.so` | LD_PRELOAD developer binder for local integration |

Executable names are stable because they describe the node role.

## Testing and CI

The test binary is `cmake-build-release/nr-tests`, driven by `ctest`. Local
entry points:

```bash
make test
./cmake-build-release/nr-tests --no-version --test-case="lte/drb/*"
./cmake-build-release/nr-tests --no-version --test-case="nr/gnb/*"
./cmake-build-release/nr-tests --no-version --test-case="lib/rlc/*"
```

CI verifies the exact pushed commit. GCC and Clang exercise the combined
build, and separate jobs check the LTE-only and NR-only binaries and archives.
The ASan+UBSan and coverage jobs run the isolated production NR profile with
real SCTP and TUN. LTE retains its production EPS lifecycle, DRB user plane and
privileged mobility gates. The Python job checks the harness and architecture
rules. Applicable production interoperability changes also require bounded
regression against the deployed EPC or 5GC. Record that outcome independently
from isolated testing and hosted exact-SHA CI. See the
[acceptance procedure](docs/operations/dual-rat-real-core-acceptance.md).

Privileged cases require root, a real `/dev/net/tun` and a private network
namespace:

```bash
sudo unshare --net -- bash -c '
  ip link set lo up
  export RANWEAVE_RUN_PRIVILEGED_TUN_TESTS=1
  ./cmake-build-release/nr-tests --no-skip --test-case="<exact title>"
'
```

## Documentation index

| Topic | Location |
|---|---|
| Source tree and ownership | `docs/architecture/source-tree.md` |
| Library dependency boundaries | `docs/architecture/library-dependency-boundaries.md` |
| Product capability matrix | `docs/architecture/product-capability-matrix.md` |
| Product development roadmap | `docs/architecture/product-development-roadmap.md` |
| Architecture records | `docs/architecture/` |
| Protocol records | `docs/protocols/` |
| NR RLC engine and bearer contract | `docs/protocols/nr-rlc-engine.md`, `docs/protocols/nr-rlc-bearer-integration-contract.md` |
| Production NR signaling runtime | [Radio profile](docs/protocols/nr-radio-bearer-transport.md), [SRB runtime](docs/protocols/nr-srb-runtime.md), [AS activation](docs/protocols/nr-rrc-as-security-activation.md) |
| NR CM-IDLE and Service Request | [Lifecycle and boundaries](docs/protocols/nr-cm-idle-service-restoration.md), [isolated scenarios](docs/operations/nr-deterministic-integration-testing.md) |
| NR Registration Update | [Lifecycle, security and backoff](docs/protocols/nr-registration-update-lifecycle.md), [deterministic scenarios](docs/operations/nr-deterministic-integration-testing.md) |
| NR PDCP, AS security and bearer composition | `docs/protocols/nr-pdcp-engine.md`, `docs/protocols/nr-as-security-foundation.md`, `docs/protocols/nr-pdcp-rlc-bearer-integration-contract.md` |
| User-plane records | `docs/user-plane/` |
| QoS rate control | [Enforcement and ownership](docs/user-plane/dual-rat-qos-enforcement.md), [isolated production acceptance](docs/operations/qos-rate-control-testing.md) |
| Bearer and QoS-flow modification | [LTE](docs/protocols/lte-bearer-modification.md), [NR session modification](docs/protocols/nr-pdu-session-modification.md), [NR QoS rules](docs/protocols/nr-qos-flow-management.md) |
| Dual-stack runtime and tests | [User plane](docs/user-plane/dual-rat-ipv6-user-plane.md), [isolated acceptance](docs/operations/dual-stack-integration-testing.md) |
| Performance records | `docs/performance/` |
| Operations and real-core acceptance | [Dual-RAT policy and procedure](docs/operations/dual-rat-real-core-acceptance.md), [NR Open5GS](docs/operations/nr-open5gs-interoperability.md) |
| CI jobs, evidence and budgets | [CI reliability and evidence](docs/operations/ci-reliability-and-evidence.md) |
| Historical engineering records | `docs/history/README.md` |
| Agent and development rules | `AGENTS.md` |

## Development roadmap

- Validate the preserved UE TUN scheduling candidate in a quiet host window.
- Continue toward sustained single-UE 1 Gbps uplink and downlink.
- Keep LTE and NR protocol implementations separate while making shared
  ownership explicit.
- Close the applicable live qualification gaps using existing authorized
  profiles and obtain separate approval for shared policy changes.
- Add RAT-specific modules under `src/nr/` or `src/lte/`; add a component to
  `src/lte/common/` only when both LTE eNB and LTE UE use it.

## Source provenance

The NR implementation follows an earlier upstream 5G simulator design; owner
work adds LTE, dual-RAT lifecycle tooling, QoS evidence tooling and the current
product structure. Exact upstream and per-file provenance records are kept in
the owner's local, non-published evidence. Third-party components and their
licenses are listed in `THIRD_PARTY_NOTICES.md`.

## License and third-party notices

The repository is Public. Publication remains subject to licence and rights
clearance; do not change visibility without owner approval. It does not carry a
project-level `LICENSE` file, and no open-source project licence is offered.

Third-party components and reference material retain their own licenses and
notices; see `THIRD_PARTY_NOTICES.md` and the file headers under `src/ext`.
Some protocol fixtures and references are attributed to srsRAN 4G
(AGPL-3.0-or-later) and must not be redistributed without complying with those
terms.
