# RANWeave Dual-RAT Product Capability Matrix

This document is the maintained product and protocol capability baseline for
RANWeave, audited at baseline SHA `afe5ba2bb7858a3b8de55eb93d2d6aba7df0da5f`
(`develop`, `Test` #108, Run ID `46851629580`, 9/9 CI jobs green).

Capabilities are classified independently from source files, production
entrypoints, build targets, configuration parsers, deterministic tests,
multi-process runs and live core-network evidence. Passing compilation,
upstream documentation, or generated ASN.1 schemas do not establish runtime
support.

The [dual-RAT live acceptance record](../operations/dual-rat-real-core-acceptance.md)
tracks profile-specific real-core verification on the newer runtime
`12a431d5d58107eb78b5fd6551149e1af06509ce`. The primary IPv4 runs exercise
production LTE simulated Uu and NR Profile 2. Each later runtime delivery
records its own applicable isolated and real-core outcomes.

## 1. Capability evidence states

| State | Meaning |
|---|---|
| `NOT_IMPLEMENTED` | No production or codec implementation exists in the tree. |
| `SOURCE_ONLY` | Implementation exists in source files/library targets, not linked or called in production paths. |
| `PARTIALLY_IMPLEMENTED` | Subset or codec exists, or runtime wiring is incomplete. |
| `PRODUCTION_INTEGRATED` | Wired into production executable call paths (`nr-gnb`, `nr-ue`, `lte-enb`, `lte-ue`). |
| `DETERMINISTICALLY_VERIFIED` | Verified by deterministic CTest/doctest suites against in-process or isolated peers. |
| `MULTIPROCESS_VERIFIED` | Verified across separate OS processes and/or real Linux TUN devices in a network namespace. |
| `REAL_CORE_VERIFIED` | Verified against a running Open5GS core network (recorded with its historical SHA). |
| `ACCEPTED_WITH_LIMITATIONS` | Accepted under explicit documented boundaries (e.g., isolated core or bounded profile). |
| `ACCEPTED` | Fully accepted for the stated scope on the audited baseline. |
| `DEFERRED` | Intentionally postponed by engineering/authorization policy. |
| `BLOCKED` | Blocked by host co-tenancy, core-network limits, or missing authorization. |
| `BLOCKED_CORE_COMPATIBILITY` | The observed core behavior prevents the selected profile from proceeding. |
| `NOT_ESTABLISHED` | Claimed or inherited externally without RANWeave acceptance evidence on this tree. |

## 2. Architecture closure summary

- Monolithic `common-lib` has been retired (`src/lib/CMakeLists.txt`).
- All 105 files in `src/lib/` belong to one of five RAT-neutral libraries (`common-crypto`, `common-udp`, `common-sctp`, `common-asn-utils`, `common-app`) or six NR-exclusive libraries (`nr-app`, `nr-ngap`, `nr-rrc`, `nr-nas`, `nr-rls`, `nr-rlc`).
- Standalone `RANWEAVE_BUILD_LTE=ON -DRANWEAVE_BUILD_NR=OFF` and `RANWEAVE_BUILD_LTE=OFF -DRANWEAVE_BUILD_NR=ON` builds succeed without cross-RAT static archives (`docs/architecture/library-dependency-boundaries.md`).
- `cmake/ArchitectureGate.cmake` enforces all cross-RAT, intra-LTE, identity and `tun-platform` boundaries at configure time.

## 3. LTE capability matrix (`lte-enb`, `lte-ue`)

### 3.1 LTE eNB and S1AP (`src/lte/enb/`, target `lte-enb-lib`)

| Capability | State | Source & Production Path | Tests & Evidence | Known Limitations |
|---|---|---|---|---|
| SCTP association & recovery | `REAL_CORE_VERIFIED` (`3ac2b88a`); `DETERMINISTICALLY_VERIFIED` (`afe5ba2b`) | `src/lte/enb/app.cpp`, `recovery.cpp` -> `common-sctp` (PPID 18) | `test/lte/recovery.cpp`, `test/lte/enb.cpp`; Open5GS 2.8.0 (`3ac2b88a`) | S1 recovery validated deterministically; no live MME restart run |
| S1 Setup Req / Resp / Failure | `REAL_CORE_VERIFIED` (`3ac2b88a`); `DETERMINISTICALLY_VERIFIED` (`afe5ba2b`) | `src/lte/enb/codec.cpp` -> `app.cpp` | `test/lte/enb.cpp`, `test/lte/enb_uu_integration.cpp` | Macro eNB ID only; fail-closed on unsupported extensions |
| Initial UE Message | `MULTIPROCESS_VERIFIED` | LTE `codec.cpp`, `multiplexer.cpp` | Production EPS Attach and embedded NAS | Bounded macro eNB profile |
| Initial Context Setup & UE Context Mod / Release | `MULTIPROCESS_VERIFIED` (setup and release) | LTE `codec.cpp`, `multiplexer.cpp`, `ue_registry.cpp` | Production S1AP setup and release, E-RAB/TEID lifecycle and UE radio release | Context Modification has separate bounded coverage |
| E-RAB Setup & E-RAB Release | `DETERMINISTICALLY_VERIFIED` (`afe5ba2b`) | `codec.cpp`, `multiplexer.cpp`, `ue_registry.cpp` | `test/lte/erab.cpp` (15), `test/lte/restoration.cpp` | Not separately re-run on live EPC |
| E-RAB Modify | `MULTIPROCESS_VERIFIED` | Encoded S1AP dispatch and response in `multiplexer.cpp` | Private production IPv4 and IPv4v6 cases and `test/lte/modify.cpp` | Live-EPC modification requires separate qualification |
| S1AP Paging (PCCH) | `MULTIPROCESS_VERIFIED` (`afe5ba2b`) | `codec.cpp`, `multiplexer.cpp`, `rrc_paging.cpp` | `test/lte/paging.cpp`, `test/lte/production_uu_attach.cpp` | — |
| S1 Handover (Prep / Alloc / Exec / Notify / Source Release / Isolated Core Path) | `ACCEPTED_WITH_LIMITATIONS` (isolated simulator only) | `handover_admission.cpp`, `handover_preparation.cpp`, `handover_orchestration.cpp`, `handover_core_path.cpp`, `handover_source_release.cpp`, `handover_live_ingress.cpp` | `test/lte/handover_*.cpp` (157 cases + 2 privileged `unshare --net` cases) | Intra-LTE only; `LIVE_HANDOVER_EXECUTION_READY=false`; `SOURCE_PROVENANCE_READY=false`; Path Switch excluded |
| Multi-UE context isolation (`1..512`) | `REAL_CORE_VERIFIED` (`5fe0334f` isolated EPC); `DETERMINISTICALLY_VERIFIED` (`afe5ba2b`) | `ue_registry.cpp`, `multiplexer.cpp`, `process_fleet.cpp` | `test/lte/multi_ue.cpp`, `test/lte/capacity_512.cpp`, `test/lte/process_fleet.cpp` | Isolated EPC 512-UE acceptance not re-run after architecture refactor |

### 3.2 LTE UE and EPS NAS (`src/lte/ue/`, target `lte-ue-lib`)

| Capability | State | Source & Production Path | Tests & Evidence | Known Limitations |
|---|---|---|---|---|
| EPS Attach / Detach (over SRB1) | `REAL_CORE_VERIFIED` (`3ac2b88a`); `MULTIPROCESS_VERIFIED` (`afe5ba2b`) | `src/lte/ue/{app,nas,lifecycle,uu_transport}.cpp` | `test/lte/production_uu_attach.cpp`, `test/lte/lifecycle.cpp` | — |
| EPS-AKA & NAS Security (EEA0/1/2/3, EIA1/2/3) | `REAL_CORE_VERIFIED` (`3ac2b88a`); `DETERMINISTICALLY_VERIFIED` (`afe5ba2b`) | `src/lte/ue/{nas,security}.cpp` -> `common-crypto` | `test/lte/security.cpp`, `test/lte/ue.cpp` | Auth failure & bad MAC rejection covered deterministically |
| ESM Information & Default EPS Bearer | `REAL_CORE_VERIFIED` (IPv4, IPv6 and IPv4v6 on the qualified EPC); `MULTIPROCESS_VERIFIED` (all three families) | `nas.cpp`, `app.cpp`, `lifecycle.cpp` | `test/lte/nas_esm.cpp`, production Uu and dual-stack fixtures | IPv6 and IPv4v6 require simulated Uu |
| Dedicated EPS Bearer & Deactivation | `MULTIPROCESS_VERIFIED` (`afe5ba2b`) | `nas.cpp`, `app.cpp` (`dedicatedBearers`, max 7, non-empty TFT) | `test/lte/restoration.cpp`, `test/lte/ue_mobility_target.cpp` (privileged) | The deployed test profiles produced only a default bearer during bounded standalone data sessions |
| Bearer Modification (`ModifyEpsBearerContextRequest`) | `MULTIPROCESS_VERIFIED` | Protected NAS dispatch in `app.cpp` and candidate policy in `nas.cpp` | TFT replacement/add/delete, bad TFT rejection and real TUN/DRB/S1-U traffic | Bounded default/dedicated policy |
| GUTI, TAI List (types 0/1/2), Normal & Periodic TAU | `DETERMINISTICALLY_VERIFIED` (`afe5ba2b`) | `tai.cpp`, `lifecycle.cpp`, `trigger.cpp`, `app.cpp` | `test/lte/tai.cpp`, `test/lte/tau_accept.cpp`, `test/lte/ue_tau_wait.cpp` | Live EPC periodic/inter-TA TAU not verified in CI |
| ECM-IDLE, Service Request & Paging Restoration | `MULTIPROCESS_VERIFIED` (`afe5ba2b`) | `paging.cpp`, `lifecycle.cpp`, `app.cpp` | `test/lte/production_uu_attach.cpp`, `test/lte/ue_mobility_target.cpp` | Live EPC idle-release not accepted in `3ac2b88a` |

### 3.3 LTE Simulated Radio, RRC, RLC, PDCP, User Plane, QoS & Mobility

| Capability | State | Source & Production Path | Tests & Evidence | Known Limitations |
|---|---|---|---|---|
| Simulated Uu & Legacy Radio Link | `REAL_CORE_VERIFIED` (`3ac2b88a` legacy, `5fe0334f` Uu isolated) | `src/lte/ue/uu_transport.cpp`, `src/lte/common/rrc-runtime/uu_transport.cpp`, `src/lte/common/radio-link/radio_link.cpp` | `test/lte/uu_socket.cpp`, `test/lte/uu_config.cpp` | UDP simulation; no PHY, RF, or MAC scheduling |
| LTE RRC (SRB0/SRB1/DRB12, UPER containers) | `REAL_CORE_VERIFIED` (`5fe0334f` isolated); `DETERMINISTICALLY_VERIFIED` (`afe5ba2b`) | `src/lte/common/rrc-runtime/` (`rrc_initial_access`, `rrc_srb1_runtime`, `rrc_drb_config`, `rrc_paging`, `rrc_connection_release`), `src/lte/common/rrc/` | `test/lte/rrc_*.cpp`, `test/lte/srb1_runtime.cpp` | Bounded UPER subset; live AS SMC (`AS_SMC_RUNTIME_READY=false`) & live HO RRC (`UE_RADIO_EXECUTION_READY=false`) incomplete |
| LTE RLC (TM on SRB0, AM on SRB1/DRB) | `REAL_CORE_VERIFIED` (`5fe0334f` isolated); `MULTIPROCESS_VERIFIED` (`afe5ba2b`) | `src/lte/common/rrc-runtime/{rlc_tm,lte_am,rlc_am,lte_am_bearer}.cpp` | `test/lte/lte_am.cpp`, `test/lte/lte_am_uu.cpp`, `test/lte/rlc_am.cpp` | UM mode not implemented |
| LTE PDCP (SRB1 5-bit SN + EIA/EEA; DRB12 12-bit SN + EEA) | `REAL_CORE_VERIFIED` (`5fe0334f` isolated); `MULTIPROCESS_VERIFIED` (`afe5ba2b`) | `src/lte/common/rrc-runtime/srb1_pdcp.cpp`, `src/lte/common/security/pdcp_security.cpp` | `test/lte/srb1_runtime.cpp`, `test/lte/as_security.cpp`, `test/lte/drb_user_plane.cpp` | DRB UP integrity (`PDCP_UP_INTEGRITY_READY=false`), ROHC, 7/15/18-bit SN absent |
| LTE User Plane (TUN, IP, S1-U GTP-U, TFT, End Marker, Retired TEID) | `REAL_CORE_VERIFIED` (IPv4, IPv6 and IPv4v6 on the qualified EPC); `MULTIPROCESS_VERIFIED` (all three families) | `ip-platform`, `tun-platform`, `lte-tft`, LTE Uu DRB and S1-U | GTP-U/retirement tests, IPv6 TFT vectors and production Uu fixtures | Dedicated IPv6 TFT subset has deterministic coverage. Live IPv6 mobility is open |
| LTE QoS rate control | Bounded implementation | `src/lte/qos.hpp`, eNB S1-U and UE TUN uplink | UE-AMBR, single-PDN APN-AMBR uplink and dedicated GBR bearer MBR. See [acceptance](../operations/qos-rate-control-testing.md). | Live UE APN-AMBR uplink rate rejection was verified at 128 kbit/s. Live MBR, policy modification and GBR minimum service have separate gates |

## 4. NR capability matrix (`nr-gnb`, `nr-ue`, `nr-cli`)

Inherited from the earlier upstream 5G implementation and decoupled onto explicit shared/NR
libraries (`common-*`, `nr-*`). Upstream README claims are not treated as
current RANWeave verification evidence.

### 4.1 NR gNB and NGAP (`src/nr/gnb/`, target `gnb`)

| Capability | State | Source & Production Path | Tests & Evidence | Known Limitations |
|---|---|---|---|---|
| SCTP & NG Setup / Error / Overload / AMF Config | `MULTIPROCESS_VERIFIED` (SCTP and NG Setup) | `src/nr/gnb/sctp/task.cpp`, `ngap/{interface,transport}.cpp` | NG Setup verified in both the deterministic profile and the authorized real core | Error/Overload/AMF Config outside the verified profile. AMF TNL remains partial. AMF-initiated partial NG Reset is verified in isolated multiprocess (`NR_NGAP_AMF_PARTIAL_RESET`: positive 3/3 + control 3/3); AMF-initiated Full (nG-Interface/reset-all) NG Reset is also verified in isolated multiprocess (`NR_NGAP_AMF_FULL_RESET`: positive 3/3 + no-Reset control 1/1). Real-core and multi-AMF/failover remain out of scope |
| Initial UE Message & `extractSliceInfoAndModifyPdu` | `DETERMINISTICALLY_VERIFIED` & `MULTIPROCESS_VERIFIED` | `src/nr/gnb/ngap/nas.cpp` → `nr-nas` | `test/nr/gnb/nas.cpp`, registration over production RRC/N2 | Only removes Requested NSSAI in a plain Registration Request. Preserves other bytes and passes through protected NAS |
| Initial Context Setup & UE Context Mod / Release | `MULTIPROCESS_VERIFIED` (setup and release) | `src/nr/gnb/ngap/context.cpp` | Production N2 setup with UE-AMBR and UE Context Release ending in RRC Release | UE-AMBR from Initial Context Setup or standalone PDU Session Resource Setup is owned by GTP. Context Modification waits for its confirmation |
| PDU Session Resource Setup / Release | `MULTIPROCESS_VERIFIED` (IPv4) | `src/nr/gnb/ngap/session.cpp` | Two PSIs and independent release in the fixture. Real standalone setup and release on legacy, SRB-aware and full bearer-aware, including a same-DNN dual-session run in the full profile. | Bounded Resource Modify has its own row below |
| PDU Session Resource Modify | `MULTIPROCESS_VERIFIED` | `src/nr/gnb/ngap/modification.cpp` | Production NGAP, protected RRC and NAS with real N3/TUN IP | One added non-GBR flow or bounded rate-only Session-AMBR on the existing DRB and tunnels |
| NGAP Paging | `MULTIPROCESS_VERIFIED` (paging-triggered restoration) | `src/nr/gnb/ngap/radio.cpp`, `rrc/handler.cpp` | SCTP Paging on stream zero, wrong-identity isolation, idle UE Service Request and protected DRB restoration in the deterministic fixture | Real-core Paging trigger remains `BLOCKED_AUTHORIZATION` |
| NGAP UE Context identity, release barrier & lifecycle | `DETERMINISTICALLY_VERIFIED` (identity / zero / idempotent deletion / release completion barrier) | `src/nr/gnb/ngap/{management,context,transport,interface}.cpp`, `src/nr/gnb/{rrc,gtp}` acknowledgements | `test/nr/gnb/ngap.cpp` (10 cases): AMF-scoped identity, zero, idempotent deletion; release barrier sends Release Complete only after both RRC and GTP acknowledgements (GTP-first, RRC-first, stale/duplicate). Existing multiprocess release paths (registration update, CM-IDLE, RLF, full-bearer success) still green; minimal two-AMF association isolation is multiprocess verified 3/3 | The remaining dedicated release campaigns (duplicate/pending/UE-id-reuse/legacy) remain `NOT_IMPLEMENTED`. See [nr-ngap-ue-context-lifecycle](../protocols/nr-ngap-ue-context-lifecycle.md) |
| N2 Handover, Path Switch, Multi-gNB | `NOT_IMPLEMENTED` | None (procedure codes in `transport.cpp` dispatch table only) | None | No N2 handover or Xn/Path Switch state machine |

### 4.2 NR UE and 5GS NAS (`src/nr/ue/`, target `ue`)

| Capability | State | Source & Production Path | Tests & Evidence | Known Limitations |
|---|---|---|---|---|
| 5GMM Registration (Initial, Mobility, Periodic), Deregistration, Service Request, Config Update, Identity | `MULTIPROCESS_VERIFIED` (initial, isolated periodic/mobility update and CM-IDLE Service Request), `DETERMINISTICALLY_VERIFIED` (UE NAS subset) | `src/nr/ue/nas/mm/` → `nr-nas` | Protected Registration Accept/Complete and ngKSI; T3512 periodic and TAI-change mobility updates 3/3; protected request, TAI-list refresh, backoff and PDU-session retention | Real-core release/Paging/registration-update triggers are authorization-blocked; other 5GMM procedures remain narrower |
| 5G-AKA, EAP-AKA', SUCI (Profile B ECIES), 5GS NAS Security | `MULTIPROCESS_VERIFIED` (5G-AKA with NIA2/NEA2), `DETERMINISTICALLY_VERIFIED` (UE NAS/codec subset) | `src/nr/ue/nas/mm/{auth,security,ecies_profile_b}.cpp` → `common-crypto` | Verified RES*, MAC, COUNT and protected registration. Unit coverage for Profile B and EAP-AKA' | The production fixture uses null-scheme SUCI and synthetic credentials |
| 5GSM PDU Session Establishment / Modification / Release | `MULTIPROCESS_VERIFIED` | `src/nr/ue/nas/sm/` | Production setup and release for IPv4/IPv6/IPv4v6, network-initiated modify for IPv4/IPv4v6 | Modification uses Profile 2 and a bounded non-GBR flow |
| **NR UE access-failure recovery** (RRC Reject, RRC establishment failure, RRC release, RLF, T3517/T3525, Service Reject, NAS COUNT) | `MULTIPROCESS_VERIFIED` (RRC Reject 3/3, RLF 3/3; T3517 expiry and protected Service Reject via the idle fixture); `DETERMINISTICALLY_VERIFIED` (14 UE NAS cases) | `src/nr/ue/nas/mm/{radio,service,timer,messaging,base,register}.cpp`, `src/nr/ue/rrc/{failures,connection,sap}.cpp`, `tools/nr_fixture_bearer.py` relay → `ue`, `nr-nas`, `nr-rrc` | `test/ue/nas/mm/access_failure_recovery.cpp` (`ue/nas/mm/access-failure:*`); `service-request-rrc-reject` (3/3), `radio-link-failure-recovery` (3/3), `service-request-timeout` / `service-request-reject` / `service-request-repeat`. See [nr-rrc-reject-recovery](../protocols/nr-rrc-reject-recovery.md) and [nr-radio-link-failure-recovery](../protocols/nr-radio-link-failure-recovery.md) | gNB-barred RRC-establishment-failure injection remains `NOT_IMPLEMENTED`; real-core failure campaigns `BLOCKED_AUTHORIZATION`. |

### 4.3 NR RRC, RLC, PDCP, User Plane, QoS & Mobility

| Capability | State | Source & Production Path | Tests & Evidence | Known Limitations |
|---|---|---|---|---|
| NR RRC (MIB, SIB1, Setup, UL/DL Info Transfer, Release, Paging over UDP RLS) | `MULTIPROCESS_VERIFIED` (access, release and idle restoration), `DETERMINISTICALLY_VERIFIED` (Paging encoding) | `src/nr/gnb/rrc/`, `src/nr/ue/rrc/`, `nr-rrc`, `nr-rls` | Production cell selection, setup, NAS delivery, RRC Release, CM-IDLE Service Request restoration, plus the PCCH/paging regression | Initial Security Mode runs in the bearer-aware profile. Reestablishment, Resume and Handover are `NOT_IMPLEMENTED`. |
| **NR RLC engine (`src/lib/rlc/`, target `nr-rlc`)** | **`DETERMINISTICALLY_VERIFIED`** | TM, UM 6/12-bit SN and AM 12/18-bit SN | Fixed TS 38.322 wire vectors and isolated two-endpoint scenarios in `test/lib/rlc/` | Production SRB0/TM and SRB1/AM12 use this engine |
| **NR PDCP engine (TS 38.323)** | **`DETERMINISTICALLY_VERIFIED`** | Isolated SRB12, DRB12 and DRB18, ordered receive, COUNT and t-Reordering | Fixed header/protected wire vectors, bounds and logical-time tests in `test/nr/pdcp/` | Production SRB1 uses PDCP12. The full bearer-aware profile uses protected DRB12 with a configured clear SDAP octet. |
| **NR AS security foundation (TS 33.501)** | **`DETERMINISTICALLY_VERIFIED`** | Initial 3GPP K_gNB and RRC/UP keys; NEA2/NIA2 | Independent HMAC/OpenSSL and standards vectors | Production SRB1 activates NEA2/NIA2 through RRC |
| **NR PDCP/RLC bearer composition** | **`DETERMINISTICALLY_VERIFIED`** | SRB12/AM12, DRB12/AM12, DRB18/AM18, DRB12/UM6 | Protected payload, AM retransmission, UM gaps, backpressure and generation-fenced replacement | No production bearer transport or real 5GC claim |
| **NR SRB0, SRB1 and RRC AS activation** | **`MULTIPROCESS_VERIFIED`** | Opt-in RLS bearer profile, TM for SRB0 and PDCP12/AM12 for SRB1 | Production Setup, SecurityModeCommand/Complete, protected DCCH, independent wire oracle and fault scenarios | Real 5GC signaling and protected full-profile forwarding were exercised in the authorized lab. |
| **Protected NR user plane** | `REAL_CORE_VERIFIED` (IPv4, IPv6 and IPv4v6 on the qualified 5GC); `MULTIPROCESS_VERIFIED` (full bearer-aware only) | Protected default SDAP flow plus one optional non-GBR flow per IPv4, IPv6 or IPv4v6 session, DRB12, AM12 and NEA2/NIA2 | Real TUN/N3/N6 exact packets, independent CTR/CMAC verification, single-session release, old TEID/generation refusal and recreation | Real protected IPv4, IPv6 and IPv4v6 forwarding, release and recreation are verified 3/3 after the authorized SMF CP2UP QER correction. Independent crypto and stale-traffic checks use synthetic peers. |
| **Legacy and SRB-aware NR user plane** | `MULTIPROCESS_VERIFIED` (isolated IPv4) | **Uplink**: `nr::ue::TunTask::ReceiverThread` -> `UeAppTask` -> `NasSm::handleUplinkDataRequest` -> `nr::ue::RlsControlTask::handleUplinkDataDelivery` (`rls::EPduType::DATA`, `payload=psi`, `pduId=0` raw IPv4 over UDP) -> `nr::gnb::RlsControlTask` -> `GtpTask::handleUplinkData` -> N3 GTP-U port 2152. **Downlink**: reverse path. | Three fresh runs with a kernel TUN and checked N3 datagrams in both directions | Bypasses PDCP and RLC completely (no segmentation, no ARQ, no AS ciphering); drops non-IPv4 packets |
| NR N3 GTP-U & Rate Limiter / QoS | `MULTIPROCESS_VERIFIED` & `DETERMINISTICALLY_VERIFIED` | `src/nr/gnb/gtp/{task,proto,utils}.cpp` | Exact IPv4/IPv6 inner traffic over IPv4 N3, Echo, per-PSI cleanup and retained UE AMBR | Profile 2 authenticates the selected QFI and shares Session-AMBR across both supported QFIs. Live gNB Session-AMBR rejected excess traffic in both directions at 128 kbit/s. UPF enforcement, live policy modification and general multi-DRB classification remain open |
| NR Linux TUN & Namespaces | `DETERMINISTICALLY_VERIFIED` & `MULTIPROCESS_VERIFIED` | `src/nr/ue/tun/{task,tun}.cpp` → `tun-platform` | `test/platform/tun/*` and private production fixtures | IPv6 owns the NAS IID and learns one autonomous /64 through its bearer |
| NR Multi-UE (`nr-ue -n`) & CLI (`nr-cli`) | `PRODUCTION_INTEGRATED` (`NOT_ESTABLISHED` for scale) | `src/apps/nr-ue/main.cpp` (`1..512`), `src/apps/nr-cli/main.cpp` -> `common-app`, `nr-app` | 0 automated tests | Upstream 512-UE claim is unverified in RANWeave (`NOT_ESTABLISHED`) |

| Production NR status | Result | Profile |
|---|---|---|
| `NR_SRB0_RLC_TM_RUNTIME`, `NR_SRB1_PDCP_RLC_AM_RUNTIME`, `NR_RRC_AS_SECURITY_ACTIVATION` | `MULTIPROCESS_VERIFIED` | SRB-aware and full bearer-aware |
| `NR_RRC_DRB_CONFIGURATION`, `NR_SDAP_DEFAULT_FLOW_RUNTIME`, `NR_DRB12_AM12_RUNTIME` | `MULTIPROCESS_VERIFIED` | Full bearer-aware |
| `NR_USER_PLANE_AS_SECURITY`, `NR_PROTECTED_TUN_N3_USER_PLANE` | `MULTIPROCESS_VERIFIED` | Full bearer-aware with synthetic core |
| `NR_LEGACY_REAL_5GC` | `REAL_CORE_VERIFIED` | Standalone IPv4, TUN/N3/N6 and release at `337246f1` |
| `NR_SRB_AWARE_REAL_5GC` | `REAL_CORE_VERIFIED` | RRC AS security and SRB1, plus raw IPv4 TUN/N3/N6 and release at `337246f1` |
| `NR_FULL_BEARER_REAL_5GC` | `REAL_CORE_VERIFIED` | Three fresh IPv4 runs with required/performed UP security at `f29ff202`. |
| `NR_REAL_5GC_DUAL_SESSION` | `REAL_CORE_VERIFIED` | One IPv4 `cmnet` dual-session run at `f29ff202` with independent PSIs, DRBs, TUNs and tunnels. Sibling forwarding and PDCP sequence continuity survived release and recreation. |
| `NR_REAL_5GC_PROTECTED_USER_PLANE` | `REAL_CORE_VERIFIED` | Exact bidirectional TUN/N3/N6 probes on profile 2. |
| `NR_REAL_5GC_LIFECYCLE` | `REAL_CORE_VERIFIED` | Nonzero UE release PTI, same-context recreation on a fresh DRB and deregistration. |
| `NR_CM_IDLE_SERVICE_RESTORATION` | `MULTIPROCESS_VERIFIED` (isolated) | Profile 2; access release retains PDU session/TUN, UL/Paging Service Request restores protected DRB, 10-cycle continuity. Real-core trigger `BLOCKED_AUTHORIZATION`. |
| `NR_REGISTRATION_UPDATE` | `MULTIPROCESS_VERIFIED` (isolated periodic and mobility) | Profile 2; T3512 periodic 3/3, TAI-change mobility 3/3, in-list no-update 1/1; protected request with current ngKSI/COUNT, TAI-list refresh, T3511/T3502/T3346 backoff. Real-core trigger `BLOCKED_AUTHORIZATION`. |
| `NR_ACCESS_FAILURE_RECOVERY` | `DETERMINISTICALLY_VERIFIED` + `MULTIPROCESS_VERIFIED` (RRC Reject, RLF, T3517/Service Reject) | RRC Reject, RRC establishment failure, RRC release, RLF, T3517/T3525 and Service Reject keep 5GMM/RM/CM, NAS COUNT, security context and PDU sessions; COUNT rollback only for an untransmitted initial message. Deterministic 14-case suite; production RRC Reject 3/3, RLF 3/3, T3517 and protected Service Reject via the idle fixture. gNB-barred failure injection `NOT_IMPLEMENTED`; real-core `BLOCKED_AUTHORIZATION`. |
| `NR_RRC_REJECT_RECOVERY` | `MULTIPROCESS_VERIFIED` (isolated 3/3) | Relay injects a valid ASN.1 DL-CCCH RRCReject into the real UE; the real RRC reports it and NAS aborts the Service Request; the session is preserved and restored via a specification-correct Paging Service Request with bidirectional traffic. Real-core `BLOCKED_AUTHORIZATION`. |
| `NR_RLF_RECOVERY_MULTIPROCESS` | `MULTIPROCESS_VERIFIED` (isolated 3/3) | Relay blacks out only RLS heartbeat/ack so the real UE and gNB independently detect RLF; gNB cleans the access and sends a UE Context Release Request; AMF completes the release; a Paging-triggered Service Request restores PSI=1 on a fresh TEID with bidirectional traffic. The same run replays genuine old-epoch SRB1/DRB frames through the current association and the production UE/gNB reject them by radio epoch. Real-core `BLOCKED_AUTHORIZATION`. |
| `NR_AS_SECURITY_RETIREMENT_RADIO_EPOCH` | `MULTIPROCESS_VERIFIED` (isolated 3/3) + `DETERMINISTICALLY_VERIFIED` | K_gNB is a move-only `AsKey` cleared after AS activation; K_RRCenc/K_RRCint live in the directional SRB1 PDCP contexts; K_UPenc/K_UPint live in `UpKeys`/DRB PDCP contexts. `resetBearers`/`closeBearer` retire them, the gNB retains the retired `lastEpoch`, and the UE advances `m_nextRadioEpoch` monotonically. Deterministic `nr/bearer/{as-key,as-history,srb-epoch,up-keys,drb-epoch}:*` and `nr/pdcp/release:*`. See [nr-as-security-retirement-and-radio-epoch](../protocols/nr-as-security-retirement-and-radio-epoch.md). |
| `NR_STALE_SRB_DRB_EPOCH_REJECTION` | `MULTIPROCESS_VERIFIED` (isolated 3/3) | Old-epoch SRB1 and DRB frames (both directions) replayed through the current RLS association are rejected at the production bearer ingress; the restored DRB reuses the same PSI/DRB/LCID/generation and differs only in epoch; no stale payload reaches N3/TUN and fresh traffic still flows. Real-core `BLOCKED_AUTHORIZATION`. |
| `NR_NEW_EPOCH_OPENSSL_VERIFICATION` | `MULTIPROCESS_VERIFIED` (isolated 3/3) | The restored K_gNB is derived from the actual Service Request uplink NAS COUNT; restored DRB is decoded with NEA2/NIA2 at its PDCP COUNT with exact TUN/N3 correspondence, and every restored-epoch SRB1 PDU verifies with K_RRCenc/K_RRCint (integrity-only activation plus ciphered integrity-protected, both directions). |
| `NR_NGAP_UE_CONTEXT_IDENTITY` | `DETERMINISTICALLY_VERIFIED` | `resolveUe` enforces AMF association ownership for RAN-only, AMF-only and paired identities; the same numeric AMF UE NGAP ID is isolated per association; AMF UE NGAP ID zero is valid and `-1` is the unassigned sentinel; `deleteUeContext`/`deleteAmfContext` are idempotent (find/erase). `test/nr/gnb/ngap.cpp` (7 cases). See [nr-ngap-ue-context-lifecycle](../protocols/nr-ngap-ue-context-lifecycle.md). |
| `NR_NGAP_RELEASE_COMPLETION_BARRIER` | `DETERMINISTICALLY_VERIFIED` (+ multiprocess release paths green) | Per-UE release transaction: UE Context Release Complete is sent only after both the RRC (`AN_RELEASE_COMPLETE`) and GTP (`ueReleased`) acknowledgements match the pending token+epoch; the AMF/RAN UE NGAP IDs and uplink stream are preserved while the context still exists; stale/duplicate acknowledgements are ignored; a duplicate Release Command while pending is ignored; the 1500 ms bounded RRC release deadline guarantees an acknowledgement. `test/nr/gnb/ngap.cpp` (GTP-first / RRC-first / stale-duplicate). |
| `NR_NGAP_MULTI_AMF_MULTIPROCESS_ISOLATION` | `MULTIPROCESS_VERIFIED` (isolated 3/3, minimal) | Two-AMF gNB config (two NG associations on 38412/38413) + peer `runMultiAmfIsolation`: a UE Context Release on the non-owning association is refused with an Error Indication while the original UE on its own association releases normally; scenario `multi-amf-isolation`. Internal UE-id actual reuse is `BLOCKED_BY_DESIGN`. |
| `NR_NGAP_RELEASE_DUPLICATE_IDEMPOTENCY` | `MULTIPROCESS_VERIFIED` (isolated 3/3) | Scenario `release-duplicate`: a repeated UE Context Release Command while pending is ignored (single cleanup, exactly one Release Complete) and a command after completion yields an Error Indication (no resurrection). Stale/duplicate acknowledgement rejection also covered by `test/nr/gnb/ngap.cpp`. |
| `NR_NGAP_LEGACY_PROFILE_RELEASE` | `MULTIPROCESS_VERIFIED` (isolated 3/3) | Scenario `release-legacy` runs the real legacy (non-bearer-aware, empty fixture profile) stack: NG Setup, registration, barrier release with profile-appropriate cleanup, exactly one correctly addressed Release Complete, no leaked context. |
| `NR_NGAP_RELEASE_DURING_PENDING_ACTIVITY` | `MULTIPROCESS_VERIFIED` (isolated 3/3; acceptance-point witness + same-oracle negative) — user-plane live-resource control `PARTIAL` | Scenarios `release-during-pending-activity` (3/3) and negative `release-after-setup-failure` (1/1), plus ASan/UBSan and Coverage. A default-off witness build (`RANWEAVE_NGAP_RELEASE_WITNESS=ON`) records read-only events at the real gNB acceptance point (pending snapshot before cancellation), the RRC ack, the GTP ack and the Release Complete; a shared validator (`tools/nr_pending_release_witness.py`) joins them to the peer-decoded N2 evidence by `run_id` and applies ONE pending predicate — positive true, negative false with an explicit reason, with `case_ok` (release completed normally) reported separately. Deterministic tests prove `beginContextRelease` cancels the pending data transaction and a late RRC DRB result is a no-op. LIMITS: an independent protected user-plane (D10) positive control and live GTP/RRC/AS/limiter index snapshots are NOT_OBSERVED this round, so "no stale user-plane delivery / TEID reinstallation" is PARTIAL, not claimed. Schema `ngap-release-witness/4` (fail-closed; adds peer SENT-after-send / RECV UE-id+sinfo_stream bound to accept, canonical case/slot, single-monotonic-ns window within the hard budget, and same-line/JSON-dup/bool/PSI-type rejection) adds an independent `setup_anchored` owner-bound anchor, binds ACK/Complete to run+owner-ctx+token+epoch, enforces anchor<accept<ACK<Complete, requires the peer's actual decoded failed PSI (not a constant) before the send record, records a provable finite window (only quiet_full>=nominal passes), and a batch checker enforces exactly 3 positive + 1 negative with four unique runs; v2 packages are INSUFFICIENT. Offline self-test rejects the four prior false-PASS classes; the four packages (3 pos + 1 neg) replay offline with the same code. |
| `NR_NGAP_INTERNAL_UE_ID_ACTUAL_REUSE` | `BLOCKED_BY_DESIGN` | gNB internal UE id is a monotonic, never-reset counter (`src/nr/gnb/rls/udp_task.cpp`: `++m_newIdCounter`); RAN UE NGAP id likewise monotonic. Literal same-internal-id reuse is unreachable in a live process without restart/replacing the allocator; deterministic same-id recreation + stale-ack isolation in `test/nr/gnb/ngap.cpp`. |
| `NR_NGAP_SEQUENTIAL_CONTEXT_ISOLATION` | `MULTIPROCESS_VERIFIED` (isolated 3/3) | Scenario `release-sequential-context-isolation`: two sequential real UE lifecycles (register→release A, then second real UE register→release B) in the same gNB process; B is independent (distinct internal id/epoch/RAN id/token) and A's completed release does not affect B. Sequential-isolation evidence for the BLOCKED_BY_DESIGN substitute contract; not a literal same-internal-id reuse proof. |
| `NR_NGAP_AMF_PARTIAL_RESET` | `MULTIPROCESS_VERIFIED` (isolated: positive 3/3 + no-Reset control 3/3) | `receiveNgReset` handles AMF-initiated `ResetType=partOfNG-Interface`: read-only association-scoped resolution (only `Found`; no bind / no per-UE Error Indication; AMF-only/RAN-only/dual/`AMF-ID 0`), reset-owned RRC+GTP cleanup under a distinct transaction, freezes the old UE's pendingData/Context/UeRate, adopts an in-progress normal release without a Release Complete, ignores a UE Context Release Command for a UE already owned by a reset, binds the ACK to the receiving attempt generation (drop if retired; original generation through the SCTP send guard; `clearResetStateForAmf` on shutdown), and sends a real `NGResetAcknowledge` (ordered echo, unknown included) only after NG resources/UE NGAP IDs retire. Standard APER per ITU-T X.691 §11.9.3: `SIZE(1..65536)` kept; ub=65536 is not < 64K so its length uses the general length determinant; `ngap_partial_reset_aper_length_fix()` clears this one type's PER size-constraint mapping at NgapTask construction (before any inbound decode) to restore the standard branch on both directions, and the handler enforces the 1..65536 bound fail-closed. Independent Pycrate `tools/nr_partial_reset_aper_pycrate.py` generates the complete, legal Cause+ResetType NGReset (APER-1) and decodes the candidate ACK (APER-2). D10 dual-UE partial-reset positive 3/3 + no-Reset control 3/3 (full-bearer): A's NGAP/GTP/RRC resources are cleaned, the ACK is owner-correct, A re-accesses with bidirectional UL/DL, and B keeps its original DRB/PSI/QFI/UL-DL TEID before/after with independent protection decrypt and no rebuild. `test/nr/gnb/ngap.cpp` reset/APER-1/OWNER-1/LIFECYCLE-1 + bound-negative. See [nr-ngap-amf-initiated-partial-reset](../protocols/nr-ngap-amf-initiated-partial-reset.md). |
| `NR_NGAP_AMF_FULL_RESET` | `MULTIPROCESS_VERIFIED` (isolated: positive 3/3 + no-Reset control 1/1) | `receiveNgReset` handles AMF-initiated Full `ResetType=nG-Interface` / `reset-all`: shared mandatory `Cause`; implicit target = a snapshot of ALL UEs owned by the receiving AMF/attempt (never the whole gNB, another AMF, or a UE admitted after the request); reuses the same reset-owned RRC+GTP cleanup/freeze/adoption via `beginResetCleanup`; `PendingReset.full`; **Full ACK carries NO Partial target list**; bound to the receiving attempt generation (dropped if retired; original generation through the SCTP send guard); `no targets` → one Full ACK. Shared strict Partial/FULL ACK matchers; zero-list sample carries valid Cause+ResetType. D10 dual-UE full-reset positive 3/3 + no-Reset control 1/1 (full-bearer): both UEs' NGAP/GTP/RRC retired, Full ACK without list, both re-access with fresh security/context/epoch + bidirectional UL/DL, and pre/post DRB frames independently decrypted per UE **capture generation** (relay-stamped on the genuine re-access; old key for pre, fresh key for post) with no rebuild; one NG Setup / no reconnect. `test/nr/gnb/ngap.cpp` FULL-01..06. See [nr-ngap-amf-initiated-full-reset](../protocols/nr-ngap-amf-initiated-full-reset.md). |
| `NR_NGAP_GNB_FULL_RESET` | `MULTIPROCESS_VERIFIED` (isolated: positive 3/3 + no-Reset control 1/1) | Explicit, opt-in local management entry (`nr-cli gnb-full-reset <amf-id>`) routes an `NmGnbNgapMgmt` event to the NGAP task FIFO (no pause/blocking wait); the NGAP task validates (unknown / non-READY / second-op / inbound-in-progress rejected with no wire send/cleanup), snapshots the immutable AMF owner + attempt `generation` + old UEs, encodes a legal `NG RESET` (`Cause = radioNetwork/release-due-to-ngran-generated-reason`, `ResetType = nG-Interface/reset-all`) on non-UE stream 0 via `sendNgapNonUeAttempt(generation)`, and freezes/retires the old contexts via `beginResetCleanup(..., outboundToken)` (no gNB-side ACK). One operation per transport attempt (terminal guard until the attempt retires; no wire token). `receiveNgResetAcknowledge` accepts a Full ACK only when the connection-list IE is **strictly absent** (present-empty and present non-empty rejected) on the current `WAITING` attempt; completion requires the wire ACK **AND** every old target's NGAP/GTP **and** RRC retirement; shared `GnbResetOp` quota (`m_gnbReset`) with Partial, one operation per attempt; a 5 s bounded deadline → `UNCONFIRMED` (no auto-resend, admission frozen); admission is frozen while `WAITING`/`UNCONFIRMED` and reopened on `COMPLETED` (failure needs a new attempt); a crossed inbound reset terminates it without false success; `clearGnbResetForAmf` on shutdown. Independent Pycrate `--decode-request`/`--decode-ack-presence`/`--verify-gnb-full` verify the real on-wire request + Full ACK. Historical multiprocess `gnb-full-reset` positive 3/3 + current representative 1/1 (the gNB management entry sends; the real synthetic-AMF resource table retires before ACK; both UEs re-access with per-lifecycle protection decrypt) + `d10-full-reset-control` 1/1 + `d10-full-reset` 1/1 regression. `test/nr/gnb/ngap.cpp` GNB-RESET-01..06 + FULL-06. See [nr-ngap-gnb-initiated-full-reset](../protocols/nr-ngap-gnb-initiated-full-reset.md). |
| `NR_NGAP_GNB_PARTIAL_RESET` | `MULTIPROCESS_VERIFIED` (isolated: positive 1/1 + no-Reset control 1/1 + Full representative 1/1) | Explicit opt-in local management entry (`nr-cli gnb-partial-reset <amf-id> <ran-ue-ngap-id> <amf-ue-ngap-id>`; existing local IPC boundary, no independent auth, no network surface) routes through the NGAP task FIFO. Exact one-UE dual-ID selection on a READY AMF, current `radioEpoch`/owner check, no fallback to Full; rejects unknown/non-READY/ambiguous/zero-epoch/already-reset/invalid-ID/inbound-in-progress and any second gNB-initiated Reset on the same attempt (shared Full/Partial quota, no wire send or cleanup). `GnbResetOp` emits legal `Cause=radioNetwork/release-due-to-ngran-generated-reason` + `partOfNG-Interface` ordered list on non-UE stream 0 via `sendNgapNonUeAttempt(generation)`; strict ordered Partial ACK (presence+value per index, list present non-empty, count equal) settles only wire, completion requires real NGAP/GTP/RRC retirement under frozen `owner+generation+ctx+epoch+token+kind`; outbound settlement is separated from inbound `m_resetWaiters`; 5 s deadline → `UNCONFIRMED`; a crossed inbound Reset conservatively cancels outbound while the responder ACKs normally; no admission freeze for Partial. Synthetic-AMF actual resource table retires only A before ACK (receipt `before=2;after=1`, A absent, B mapping byte-exact unchanged); real isolated run keeps one NG Setup, A re-accesses on fresh context/TEIDs/key with protected UL/DL, B keeps original bearer/DRB/QFI/TEIDs/key with pre/post protected UL/DL and during-window probes (`B_DURING_WINDOW`). Independent Pycrate verifies actual request/ACK bytes (`--verify-gnb-partial`, Full `--verify-gnb-full`). `test/nr/gnb/ngap.cpp` GNB-PARTIAL-01..04 + CLI-01; GNB-PARTIAL-05 reuses FULL-06/GNB-RESET-01..06/AMF reset/release/crossing cases. See [nr-ngap-gnb-initiated-partial-reset](../protocols/nr-ngap-gnb-initiated-partial-reset.md). |
| `NR_REAL_5GC_INTEROPERABILITY` | `ACCEPTED_WITH_LIMITATIONS` | [Qualified real IPv4 profiles and evidence boundaries](../operations/nr-open5gs-interoperability.md) |

## 5. Shared infrastructure capabilities

| Target | State | Responsibility | Tests |
|---|---|---|---|
| `ip-platform` | `DETERMINISTICALLY_VERIFIED` & `MULTIPROCESS_VERIFIED` | Bounded IPv4/IPv6 headers, address decoding and RA checks | `test/platform/ip/*` and production fixtures |
| `tun-platform` | `DETERMINISTICALLY_VERIFIED` & `MULTIPROCESS_VERIFIED` | RAT-neutral IPv4/IPv6/MTU/route configuration and fail-closed dev/inode ownership | `test/platform/tun/*` and privileged fixtures |
| `common-crypto` | `DETERMINISTICALLY_VERIFIED` & `REAL_CORE_VERIFIED` (LTE) | Milenage, KDF, HMAC-SHA256, SNOW3G/EEA1/EIA1, AES/EEA2/EIA2, ZUC/EEA3/EIA3 | `test/lib/crypt/*` (7), `test/ext/*` (7) |
| `common-udp` | `MULTIPROCESS_VERIFIED` (LTE) | `UdpServer` & `UdpServerTask` | `test/lte/*`, `test/ue/rls/*` |
| `common-sctp` | `REAL_CORE_VERIFIED` (`3ac2b88a` LTE); `DETERMINISTICALLY_VERIFIED` | `SctpClient` / `SctpServer` wrappers (PPID 18/60) | `test/lte/*` |
| `common-asn-utils` | `PRODUCTION_INTEGRATED` | Generic `asn1c` helpers (`BIT_STRING`, `OCTET_STRING`, `INTEGER`, `DeepCopy`) | Exercised by NR `nr-ngap`/`nr-rrc` |
| `common-app` | `PRODUCTION_INTEGRATED` | Process lifecycle (`RunAtExit`), `CliServer` UDP transport, `ProcTable` | Exercised by `nr-gnb`/`nr-ue`/`nr-cli` |
| `devbnd` | `PRODUCTION_INTEGRATED` | `LD_PRELOAD` local bind interceptor (`libdevbnd.so`) | Built in combined & standalone modes |

## 6. Cross-RAT capability comparison

| Capability | LTE implementation | LTE evidence | NR implementation | NR evidence | Known gap | Priority |
|---|---|---|---|---|---|---|
| Core-network connection | S1-MME SCTP + S1 Setup + recovery (`lte-enb-lib`) | `REAL_CORE_VERIFIED` (`3ac2b88a`), `DETERMINISTICALLY_VERIFIED` (`afe5ba2b`) | N2 SCTP + NG Setup (`gnb`); AMF-initiated partial NG Reset | `MULTIPROCESS_VERIFIED` (NG Setup); partial NG Reset `DETERMINISTICALLY_VERIFIED` | Real NR NG Setup verified. AMF-initiated partial NG Reset implemented with a deterministic component matrix; full/whole-interface NG Reset and multiprocess reset remain open | P0 |
| Registration | EPS Attach/Detach/TAU (`lte-ue-lib`) | `REAL_CORE_VERIFIED` (`3ac2b88a`), `MULTIPROCESS_VERIFIED` (`afe5ba2b`) | 5GMM Initial/Mobility/Periodic Reg & Dereg (`ue`) | `MULTIPROCESS_VERIFIED` (initial registration) | Real NR initial registration and deregistration verified | P0 |
| Authentication | EPS-AKA (`Milenage` + `KDF`) | `REAL_CORE_VERIFIED` (`3ac2b88a`), `DETERMINISTICALLY_VERIFIED` | 5G-AKA & EAP-AKA' + SUCI ECIES Profile B | `MULTIPROCESS_VERIFIED` (5G-AKA) | NR EAP-AKA' and SUCI Profile B retain unit evidence | P0 |
| Security | NAS EEA/EIA + AS PDCP/SRB1/DRB (`lte-security`) | `REAL_CORE_VERIFIED` (`5fe0334f` isolated), `MULTIPROCESS_VERIFIED` | 5GS NAS security and isolated NR AS KDF/NEA2/NIA2 | NAS `MULTIPROCESS_VERIFIED`; AS foundation `DETERMINISTICALLY_VERIFIED` | LTE live AS SMC over RRC incomplete; NR SRB1 AS activation is `MULTIPROCESS_VERIFIED` in the opt-in simulator profile | P1 |
| Session management | EPS bearer setup, modify and deactivation | `MULTIPROCESS_VERIFIED` | Establish, network-initiated modify and release | `MULTIPROCESS_VERIFIED` | Live modification remains open in each RAT | P1 |
| Bearer or QoS Flow handling | QCI/ARP/TFT, non-GBR AMBR and dedicated GBR bearer MBR | Bounded profile | Profile 2 has two non-GBR QFIs per PSI and shared atomic UE/session admission | Bounded profile | GBR minimum service, NR GBR/MFBR and scheduling remain deferred | P0 / P2 |
| Simulated radio access | UDP simulated Uu + legacy radio link (`lte-radio-link`) | `MULTIPROCESS_VERIFIED`, `REAL_CORE_VERIFIED` | UDP RLS (`nr-rls`) | `test/ue/rls` (3), `test/lib/rls` (2) | Neither has PHY/RF/MAC scheduling | N/A (by design) |
| RRC | Bounded UPER subset (SRB0/SRB1/DRB12/HO containers) | `REAL_CORE_VERIFIED` (`5fe0334f`), `DETERMINISTICALLY_VERIFIED` | `asn-rrc` MIB/SIB1/Setup/InfoTransfer/Release/Paging | `MULTIPROCESS_VERIFIED` (access and release) | NR supports the full-profile DRB configuration subset. NR mobility and LTE live HO RRC remain open. | P1 |
| RLC | LTE TM (SRB0) + AM (SRB1/DRB) | `MULTIPROCESS_VERIFIED`, `REAL_CORE_VERIFIED` (`5fe0334f`) | `nr-rlc` TM / UM / AM engine | `DETERMINISTICALLY_VERIFIED` (engine only) | SRB0/TM, SRB1/AM12 and full-profile DRB/AM12 are `MULTIPROCESS_VERIFIED`. | P1 |
| PDCP | LTE SRB1 PDCP + DRB12 PDCP | `MULTIPROCESS_VERIFIED`, `REAL_CORE_VERIFIED` (`5fe0334f`) | NR SRB12 / DRB12 / DRB18 | `DETERMINISTICALLY_VERIFIED` (engine and RLC composition) | Full-profile DRB12 is `MULTIPROCESS_VERIFIED`. | P1 |
| User plane | TUN ↔ PDCP ↔ RLC AM ↔ Uu ↔ S1-U GTP-U | `REAL_CORE_VERIFIED` (historical IPv4), `MULTIPROCESS_VERIFIED` | TUN ↔ N3 via raw IPv4 or protected profile 2 | `REAL_CORE_VERIFIED` (qualified IPv4), `MULTIPROCESS_VERIFIED` | Isolated IPv6 and IPv4v6 use IPv4 GTP-U transport | P1 |
| Mobility | ECM-IDLE SR/Paging/TAU (`MULTIPROCESS_VERIFIED`); Isolated S1 HO | `MULTIPROCESS_VERIFIED` (Idle/HO isolated); live HO `DEFERRED` | CM-IDLE/Paging/Mobility Reg (UE NAS); N2 HO `NOT_IMPLEMENTED` | UE unit subset | LTE live S1 HO unverified; NR N2/Xn HO absent | P1 |
| Paging | S1AP Paging -> PCCH -> S-TMSI match -> SR | `MULTIPROCESS_VERIFIED` (`afe5ba2b`) | NGAP Paging -> PCCH -> 5G-S-TMSI -> SR -> protected DRB restoration | `MULTIPROCESS_VERIFIED` (isolated) | Real-core Paging/access-release trigger remains authorization-blocked | P0 |
| IPv4 and IPv6 | IPv4, IPv6 and IPv4v6 on simulated Uu | `MULTIPROCESS_VERIFIED` | IPv4, IPv6 and IPv4v6 on profile 2 | `MULTIPROCESS_VERIFIED` | Real EPS/5GS IPv6 and IPv6 outer transport require separate evidence | P1 |
| Multi-UE management | Process-per-UE (`lte-ue`), eNB registry `1..512` | `REAL_CORE_VERIFIED` (`5fe0334f`), `DETERMINISTICALLY_VERIFIED` | Single-process multi-UE (`nr-ue -n 1..512`) | `PRODUCTION_INTEGRATED`, `NOT_ESTABLISHED` | NR multi-UE scale & isolation unverified | P2 |
| Failure isolation | Per-UE registry/TEID retirement/SCTP recovery | `DETERMINISTICALLY_VERIFIED` (`multi-ue/*`, `recovery/*`) | Per-UE contexts in gNB/UE | `DETERMINISTICALLY_VERIFIED` (session and UE scope) | NR multi-UE process-fleet isolation unverified | P0 |
| Runtime observability | Logs, S1-U/RLC counters, opt-in RLC trace, `process_fleet` | `DETERMINISTICALLY_VERIFIED` | Logs, `nr-cli` (`STATUS`/`INFO`/`PS_LIST`/etc.) | `PRODUCTION_INTEGRATED` | LTE lacks interactive CLI; NR lacks structured metrics | P2 |
| Resource scalability | 512 UEs isolated EPC (`5fe0334f`), 256 UEs shared EPC (`03c09aa9`) | `REAL_CORE_VERIFIED` (historical SHAs; not re-run on `afe5ba2b`) | `nr-ue -n 512` bound | `NOT_ESTABLISHED` | Post-refactor 512-UE LTE revalidation pending auth | P2 / P3 |
| Throughput | Shared EPC legacy 941.4/947.2 Mbps; Uu isolated 144.1/153.7 Mbps | Historical measurements (1 Gbps `BELOW_TARGET`) | Unmeasured | `NOT_MEASURED` | PGW-U 1-core ceiling; UE TUN candidate `BLOCKED_HOST_CO_TENANCY` | P3 |
| Automated acceptance | 893 ordinary + 5 privileged LTE cases + lifecycle + DRB | `ACCEPTED` (`afe5ba2b`, CI #108 9/9) | UE and gNB regressions, plus isolated NR production acceptance | `MULTIPROCESS_VERIFIED` (deterministic profile) | Bounded real 5GC qualification is recorded separately | P0 |

### Test AF tooling (Rx and N5)

`tools/test_af/` provides test-owned LTE Rx (Diameter) and NR N5
(`Npcf_PolicyAuthorization`) adapters with an explicitly gated operational mode
(`mode: live`, `lab: true`, allowlisted peer, `--enable-live`) and 26
deterministic tests covering codec, lifecycle, timeout, delete-on-failure,
invalid configuration and production isolation. It is excluded from every
production target. Real-core AF integration (new PCRF Diameter peer, PCF AF
permission/BSF binding and shared `cmnet` policy) remains `BLOCKED_AUTHORIZATION`
pending the consolidated proposal.

## 7. Historical acceptance boundaries and deferred work

- **Live Open5GS single-UE Attach + bidirectional user plane**: verified at `3ac2b88ad855464d360333fc006f2be778452234` (CI run `45555233958`). Not re-executed against the live EPC after architecture modernization.
- **LTE 512-UE isolated EPC acceptance**: verified at `5fe0334fc1eff314fb7ee3081ab61e4842f0937b` (CI #96 run `46369946315`); separate 256-UE shared-EPC continuation at `03c09aa9`. Preserved as historical acceptance; not re-run on `afe5ba2b`.
- **Single-UE throughput**: kept strictly separated between legacy radio path on shared EPC (941.4 Mbps UL / 947.24 Mbps DL over 60 s, 999.71 Mbps 1 s peak, bottleneck PGW-U single thread) and production Uu+PDCP+RLC AM on isolated EPC (144.12 Mbps UL / 153.72 Mbps DL over 10 s).
- **Deferred UE TUN scheduling candidate**: remains `BLOCKED` (`BLOCKED_HOST_CO_TENANCY`), preserved verbatim under `docs/history/evidence/tun-scheduling-candidate/` (not in production source).
- **CI assertion count note**: Release full build runs `145,529` assertions while ASan/Coverage `--target nr-tests` builds run `145,506` assertions because `lte/fleet: the launcher starts and cleans up real lte ue processes` (`test/lte/process_fleet.cpp`) executes 23 child-process assertions only when sibling `lte-ue` exists.

## Current audit: `14b23201` (2026-12-11)

This section rebaselines the current tree without replacing the detailed
records above. Audit basis: source entrypoints, deterministic case names,
isolated harnesses and the documented live records. No live result was re-run
on this SHA for the legacy performance/scale claims.

Status vocabulary: `PRODUCTION` (wired into a production entrypoint),
`DETERMINISTIC`, `ISOLATED`, `LIVE`, `SOURCE_ONLY`, `NOT_IMPLEMENTED`,
`DEFERRED`, `BLOCKED_EXTERNAL`, `HISTORICAL`.

| Area | LTE | NR | Evidence / boundary |
|---|---|---|---|
| RAN control (S1AP/NGAP, SCTP) | PRODUCTION, DETERMINISTIC, ISOLATED, LIVE | PRODUCTION, DETERMINISTIC, ISOLATED, LIVE | LTE `src/lte/enb/{app,multiplexer,codec}.cpp`; NR `src/nr/gnb/{sctp,ngap}`. NR has no NG Reset/reconnect tests |
| NAS + AKA/security | PRODUCTION, DETERMINISTIC, LIVE | PRODUCTION, DETERMINISTIC, LIVE | LTE EIA/EEA; NR NIA/NEA. NR live NAS observed NIA2/NEA0; SUCI-B/EAP-AKA' are codec/unit-only |
| Registration/Attach/Detach | PRODUCTION, DETERMINISTIC, ISOLATED, LIVE | PRODUCTION, DETERMINISTIC, ISOLATED, LIVE | repeated lifecycle below |
| TAU / Registration Update | PRODUCTION, DETERMINISTIC; live periodic/inter-TA open | PRODUCTION, DETERMINISTIC, ISOLATED; real-core trigger authorization-blocked | keep distinct from attach |
| Service Request / Paging | PRODUCTION, DETERMINISTIC, ISOLATED; live idle-release open | PRODUCTION, PAGING FIXTURE; restoration unverified | do not equate paging delivery with restoration |
| Default/dedicated bearers and sessions | PRODUCTION; dedicated TFT/MBR isolated + live GBR/MBR | PRODUCTION; default + one non-GBR QFI; multi-session isolated + live | no GBR guarantee; NR no GBR flow |
| E-RAB/PDU session modify/release | PRODUCTION, DETERMINISTIC, ISOLATED, LIVE (MBR) | PRODUCTION, DETERMINISTIC, ISOLATED; live flow modification open | QT: MBR modification is not aggregate AMBR modification |
| IPv4/IPv6/IPv4v6 | PRODUCTION, ISOLATED (D7) | PRODUCTION, ISOLATED (Profile 2); LIVE IPv6/IPv4v6 depends on SMF CP2UP correction | GTP-U outer transport IPv4 |
| RRC/SRB | PRODUCTION; SRB0 TM, SRB1 PDCP/RLC, AS SMC over simulated Uu | PRODUCTION in SRB-aware/Profile 2; legacy has raw RRC | NR reestablishment/resume/SRB2 NOT_IMPLEMENTED |
| RLC/PDCP | PRODUCTION TM/AM10/AM12, DRB ciphering; no UM/UP integrity | PRODUCTION TM/AM12; UM/AM18 deterministic-only | component tests do not imply every profile uses them |
| DRB/SDAP + N3/TUN | PRODUCTION over simulated Uu | PRODUCTION in Profile 2 only | legacy/SRB-aware keep raw IPv4 DATA |
| Handover / mobility | RAN prep + isolated core path; live ingress refused | NOT_IMPLEMENTED (no N2/Xn) | historical evidence only |
| Error/recovery | PRODUCTION SCTP loss/backoff/stale isolation; no S1 Reset/Error Indication | Limited NGAP/SCTP cleanup; no reconnect/T310-T311 | fault fixtures are isolated |
| Multi-UE lifecycle | 512 isolated HISTORICAL at 5fe0334f; 256 real at 03c09aa9 | `-n` production option; scale/isolation NOT_ESTABLISHED | 512 online, 64 active concurrency, not 512-flow throughput |
| Performance | legacy 941/947 Mbps shared EPC (60 s TCP, PGW-U bound); Uu+PDCP/RLC 144/154 (10 s diagnostic) HISTORICAL | no throughput/scale benchmark | current SHA not re-run |
| QoS | UE-AMBR/APN-AMBR(UL)/GBR MBR live-qualified; APN-AMBR DL and UPF QER blocked by core | Session/UE-AMBR live-qualified; UPF QER not enforced by deployed data path | external UPF limitation, not simulator ownership |

NR radio profiles must stay distinct: legacy raw, SRB-aware, and full
bearer-aware Profile 2. Passing RLC/PDCP component tests or legacy-path
results do not establish Profile 2 behaviour.

### Corrected stale statements

- `docs/architecture/lte-s1-setup.md` early text saying NAS/attach/bearer/RRC
  are unsupported describes an old milestone, not the current tree.
- The archived rebaseline report saying LTE user plane is IPv4-only and
  protected NAS modification is unwired is obsolete.
- Early NR protocol-doc scope statements for raw RRC/profile-1 do not apply to
  the current SRB-aware/Profile 2 live results.
- README previously merged the isolated and shared-EPC 512 records and dropped
  the 10 s/SRTT and EPC-build qualifiers from the throughput claims; corrected.
