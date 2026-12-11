# Production UE default EPS bearer, DRB and bidirectional GTP-U user plane

## 1. Stage conclusion

| Subject | Result |
|---|---|
| ENGINEERING_CODE_DELIVERY | DELIVERED |
| PRODUCTION_UE_DEFAULT_EPS_BEARER_ACCEPTANCE | PASS (NAS ESM + production UE Attach; DRB user plane on top) |
| PRODUCTION_UE_E_RAB_ACCEPTANCE | PASS (S1AP Initial Context Setup / E-RAB Setup; existing codecs and multiplexer) |
| PRODUCTION_UE_DRB_ACCEPTANCE | PARTIAL (DRB runtime + real RRC configuration implemented and exercised at component level; production `lte-ue` DRB path is implemented but not exercised by an accepted TUN multi-process case) |
| PRODUCTION_UE_PDCP_USER_PLANE_ACCEPTANCE | PASS (DRB12, 12-bit SN, EEA2, both directions) |
| PRODUCTION_UE_RLC_USER_PLANE_ACCEPTANCE | PARTIAL (RLC AM only; UM does not exist) |
| PRODUCTION_UE_UU_DRB_TRANSPORT_ACCEPTANCE | PASS (DTCH + DRB routing over two real Uu UDP sockets) |
| PRODUCTION_UE_UL_GTPU_ACCEPTANCE | PASS (component: DRB -> production S1uEndpoint -> real GTP-U G-PDU) |
| PRODUCTION_UE_DL_GTPU_ACCEPTANCE | PASS (component: real G-PDU -> production S1uEndpoint -> DRB) |
| PRODUCTION_UE_TUN_IP_ACCEPTANCE | NOT_EXECUTED (no TUN in the ordinary matrix; TUN code unchanged and previously accepted) |
| PRODUCTION_UE_BIDIRECTIONAL_USER_PLANE_ACCEPTANCE | PARTIAL (component-level PASS; production-UE process level NOT_EXECUTED) |
| PRODUCTION_UE_ECM_IDLE_BEARER_RESTORATION_ACCEPTANCE | PASS at component level (fresh TEIDs/keys, same EBI, resumed traffic) |
| PRODUCTION_UE_POST_RESTORATION_TRAFFIC_ACCEPTANCE | PASS at component level; NOT_EXECUTED for the production UE process |
| DETERMINISTIC_MULTI_PROCESS_USER_PLANE_ACCEPTANCE | NOT_EXECUTED (the accepted multi-process control-plane suite passes 14/14; it carries no user-plane probe) |
| REAL_OPEN5GS_ATTACH_ACCEPTANCE | NOT_EXECUTED |
| LTE_512_UE_SCALE_ACCEPTANCE | NOT_EXECUTED (previous phase evidence unchanged) |
| LTE_SINGLE_UE_1GBPS_ACCEPTANCE | NOT_EXECUTED (previous phase evidence unchanged) |

No gate was fabricated. The component-level user plane is real: production classes
over real loopback UDP sockets and real GTP-U datagrams. What is missing is the
production-UE process acceptance with a real TUN and a deterministic PGW endpoint;
it is named as missing rather than replaced with a component result.

## 2. Git identity

- Starting SHA: `e1708fa80ad184891af094f202e6ca66377a7227`
- Branch: `develop`
- origin/develop at start: `e1708fa80ad184891af094f202e6ca66377a7227`
- origin/master: `4f45e18` (frozen, untouched)
- Worktree at start: clean
- Final commit: `b83b36c3cc0e6f4f86e656794d7af17dd9e9babd`
  (`feat: carry the production ue user plane over drb and s1-u`)
- origin/develop after the push: `b83b36c3cc0e6f4f86e656794d7af17dd9e9babd`
- Worktree after the commit: clean
- Exact-SHA GitHub Actions: run `45378199682`, workflow `Test`, 7/7 jobs SUCCESS

## 3. Code architecture

```
NAS ESM (UE)            src/lte/ue/nas.cpp, bearer_runtime.hpp
E-RAB (S1AP)            src/lte/enb/codec.cpp, multiplexer.cpp
RRC DRB configuration   src/lte/rrc-runtime/rrc_drb_config.{hpp,cpp}   (new)
DRB composition         src/lte/rrc-runtime/drb_runtime.{hpp,cpp}      (new)
PDCP DRB12              src/lte/security/pdcp_security.{hpp,cpp}       (EEA0 null path fixed)
RLC AM                  src/lte/rrc-runtime/lte_am*.{hpp,cpp}          (DTCH channel parameter)
Uu transport            src/lte/rrc-runtime/uu_transport.{hpp,cpp}     (LogicalChannel::DTCH)
SRB1 runtimes           src/lte/rrc-runtime/rrc_srb1_runtime.{hpp,cpp} (DTCH dispatch, reconfig)
eNB bridge              src/lte/enb/enb_rrc_bridge.{hpp,cpp}           (DRB config, DTCH send)
eNB integration         src/lte/enb/multiplexer.{hpp,cpp}              (DRB map, ready, S1-U wiring)
S1-U                    src/lte/enb/{gtpu,s1u_endpoint}.{hpp,cpp}      (Uu downlink handler)
UE application          src/lte/ue/{app,uu_transport,lifecycle}.{cpp,hpp}
```

Mapping: EPS bearer identity = E-RAB identity = DRB identity; one PDCP entity per
direction and one RLC AM bearer per DRB on DTCH. The default DRB is configured
first whatever order the E-RABs arrive in.

## 4. User-plane data path

Uplink:

```
UE TUN -> bearer selection (TFT) -> UE PDCP Protect (DRB12, EEA2)
       -> UE RLC AM -> Uu DTCH -> eNB RLC AM -> eNB PDCP Unprotect
       -> S1uEndpoint::forwardUplink -> GTP-U G-PDU -> SGW-U (real UDP)
```

Downlink:

```
SGW-U -> GTP-U G-PDU -> S1uEndpoint (TEID demux, peer check)
       -> eNB DRB PDCP Protect -> RLC AM -> Uu DTCH
       -> UE RLC AM -> PDCP Unprotect -> UE TUN
```

The DTCH payload is `kind(1) || drbIdentity(1) || body`; `kind=1` is an RLC PDU,
`kind=2` is an internal READY control (never 3GPP) restating the access generation
and the NAS-assigned PDN address.

## 5. Raw messages

The test harness preserves decoded message facts rather than a pcap:

- IP packets: constructed in the test with exact source/destination and payload;
  equality is asserted on the received bytes.
- PDCP PDUs: produced/consumed by `PdcpSecurityEntity`; the plaintext equality is
  the evidence (the ciphertext is intentionally not logged).
- RLC AM PDUs: produced by the accepted AM entity and observed by the receiving
  endpoint object.
- GTP-U G-PDUs: `gtpu::EncodeTPdu/Decode`; the test asserts the TEID and the
  payload equality of the datagram received by a real UDP socket on port 2152.
- TEIDs: allocated by the production allocator; the restored access uses a fresh
  pair and the old one stays retired.

A packet capture was not produced in this environment and is not claimed. The
S1-U acceptance uses the real SGW-U port 2152 on 127.0.0.9, because the
production `S1uEndpoint` targets `<sgwAddress>:2152`; the two S1-U cases must not
run concurrently in the same network namespace, and the CI job runs them
serially.

## 6. Data communication results

- ICMP/TCP/iperf3: NOT_EXECUTED. The component harness carries UDP-shaped IPv4
  payloads; no PGW endpoint was available, so no application-level throughput or
  loss number is reported.
- A privileged real-TUN mobility restoration and user-plane round trip was run
  under a private network namespace on this tree: 1/1 case, 49 assertions, with
  `radio-ul=1/59 radio-dl=1/61 s1u-ul=1/59 s1u-dl=1/61` and
  `tun-ul=1/59 tun-dl=1/61`. That is real kernel-TUN IPv4 traffic in both
  directions over the legacy S1-U path; it is not the default-bearer work DRB path.
- UDP-shaped component traffic (DRB path): uplink and downlink payload equality,
  two EBIs, retired/unknown/wrong-direction/oversized/duplicate-setup refusals.
- Counters: per-bearer UL/DL packets and bytes, aggregate DRB counters, eNB S1-U
  UL/DL counters, duplicate and drop counters.
- CPU/memory/throughput: NOT_MEASURED for the default-bearer work.

## 7. ECM-IDLE restoration

`test/lte/drb/ecm-idle`:
1. Attach-era bearer carries UL and DL.
2. S1 release: `UeRegistry::releaseS1` retires the access TEID, destroys the
   DRBs, retains the logical EPS bearer context; a late G-PDU for the old TEID is
   classified as retired and reaches no UE.
3. Restoration: fresh local/SGW TEIDs and fresh K_UPenc, new DRB entities, READY
   for generation 1, bidirectional traffic resumes on the same EBI.
4. The old TEID remains retired after restoration.

The production eNB side of the release is covered too:
`test/lte/enb_uu_integration.cpp` drives an S1AP UE Context Release through
`EnbMultiplexer`, which delegates to the SRB1 bridge: the real
RRCConnectionRelease is sent, exactly one UE Context Release Complete is
emitted, the DRB runtime is destroyed and the UE reaches RRC_IDLE. The EPS
bearer context is retained.

The production UE advances its access epoch on an RRC release and the eNB
advances it when that access carried a confirmed bearer transport, so the next
READY names the same epoch.

## 8. Failure tests

| Case | Result |
|---|---|
| Invalid EBI in DRB configuration | Refused at encode and decode |
| Invalid DRB identity / logical channel | Refused at encode/decode |
| Invalid TEID (unknown) | Dropped and classified as unknown |
| Retired TEID | Dropped and classified as retired; no UE delivery |
| Wrong GTP-U direction / wrong Uu direction | Refused before any bearer |
| Non-existent bearer (unknown DRB id) | Dropped as unknown bearer |
| Duplicate bearer setup | Refused, counted, no duplicate resource |
| Duplicate DRB setup | Refused (`duplicateSetups`) |
| Old TEID traffic | Retired classification; no delivery |
| Packet after bearer release | Inactive-bearer drop |
| Uu peer exit | Not exercised end-to-end for DRB (existing control-plane recovery tests unchanged) |
| GTP-U peer exit | DL simply stops; no fabricated success |
| UE/Core TUN unavailable | Production path refuses the DRB configuration (no TUN) and stays control-plane |
| Invalid IP packet | Refused by the S1-U validation; counted |
| Oversized packet | Refused by DRB (`oversizedDrops`), never truncated |
| RLC segmentation failure | AM window/refusal path counted |
| PDCP decode failure / replay | PDCP refuses; no delivery |
| Old DRB data during ECM-IDLE | No DRB exists; the frame is dropped by the DTCH owner |
| Restoration failure | READY refused; bearer stays inactive |

## 9. GitHub CI

- New blocking job in `.github/workflows/test.yml`:
  `Production DRB GTP-U User Plane (deterministic, blocking)`.
  It builds `nr-tests` and runs the five `lte/drb/*` cases plus the capability
  case, failing on any non-pass. The job needs no privilege and no TUN. It uses
  the production PDCP/RLC/Uu/S1-U classes and real UDP/GTP-U sockets; it is not
  a production-UE process job, and the production-UE process gate is reported
  NOT_EXECUTED above.

Local equivalents (final tree, one at a time; the S1-U cases must not overlap):

| Job equivalent | Result |
|---|---|
| GCC Release `ctest` | 1019/1019 passed |
| Clang Release `ctest` | 1019/1019 passed |
| ASan + UBSan `ctest` | 1019/1019 passed, no sanitizer finding |
| Coverage `ctest` | 1019/1019 passed |
| Two-process lifecycle | 14/14 passed, 243 assertions |
| Privileged TUN | 1/1 passed, 49 assertions (legacy real-TUN round trip) |

Exact-SHA GitHub Actions run (the acceptance bar):

- Workflow: `Test`, event `push`, branch `develop`, attempt 1
- Run ID: `45378199682`
- SHA: `b83b36c3cc0e6f4f86e656794d7af17dd9e9babd`
- Status/conclusion: `completed` / `success`
- Created: `2026-11-24T10:48:06Z`, completed: `2026-11-24T10:55:36Z`
- URL: https://github.com/YGone-001/RANWeave/actions/runs/45378199682

| Cloud Job | Result |
|---|---|
| Build and test (gcc) | success |
| Build and test (clang) | success |
| Test (ASan + UBSan) | success |
| Coverage | success |
| Production UE EPS lifecycle (two processes) | success |
| Privileged LTE Mobility TUN Integration | success |
| Production DRB GTP-U User Plane (deterministic, blocking) | success |

All 7 jobs are blocking and all succeeded on the exact pushed commit.

## 10. Capability matrix

True (component evidence in `test/lte/drb_user_plane.cpp`):
- `LTE_EPS_DEFAULT_BEARER_READY`
- `LTE_E_RAB_SETUP_READY`
- `LTE_PRODUCTION_PDCP_USER_PLANE_READY`
- `LTE_UU_DRB_USER_PLANE_READY`
- `LTE_S1U_GTPU_USER_PLANE_READY`
- `LTE_ECM_IDLE_BEARER_RESTORATION_READY`

False on purpose:
- `LTE_PRODUCTION_UE_DRB_READY`
- `LTE_PRODUCTION_UE_BIDIRECTIONAL_USER_PLANE_READY`
- `LTE_OPEN5GS_ATTACH_ACCEPTED`
- `LTE_DEFAULT_BEARER_OVER_SRB1_READY` (historical misnomer; a default bearer
  user plane is a DRB, not SRB1)

## 11. Unfinished work

- Production-UE multi-process user-plane acceptance with a real TUN and a
  deterministic PGW/SGW endpoint.
- Real Open5GS Attach and live core user plane.
- IPv6/dual-stack PDN, RLC UM, PDCP status report, a standard DRB release RRC
  message (drb-ToReleaseList), DRX, TAU, Recovery.
- 512-UE scale and single-UE 1 Gbps acceptance (unchanged from the previous
  phase; not re-measured here).
- the ECM-IDLE work leftovers remain as they were: the independent two-process duplicate
  Paging / Service Request / Context Restoration Response cases and the Legacy
  Detach end-to-end case are not newly closed by the default-bearer work. They stay PARTIAL and are
  not promoted to PASS because the user plane was accepted.

## 12. Next stage recommendation

Build the deterministic PGW/SGW user-plane endpoint and a privileged multi-process
case (real `lte-ue` + TUN) around the DRB path already implemented here, then run
ICMP/UDP/TCP and a controlled iperf3 baseline. Only after that should
`LTE_PRODUCTION_UE_BIDIRECTIONAL_USER_PLANE_READY` be raised.

## Appendix A — Gate-by-gate status

| Gate | Status | Basis |
|---|---|---|
| G1 precise Git baseline | PASS | HEAD/origin/develop `e1708fa`, master `4f45e18`, clean |
| G2 user-plane audit | PASS | `docs/history/lte-default-bearer-user-plane-baseline-audit.md` |
| G3 default EPS bearer activation | PASS | NAS ESM + production UE Attach; DRB adds the user plane |
| G4 EBI/PDN/QoS management | PASS | ESM identities/PDN; QoS validation and consistency tests |
| G5 UE IP/TUN configuration | PARTIAL | TUN code reused; production TUN acceptance NOT_EXECUTED |
| G6 E-RAB setup | PASS | S1AP ICS/E-RAB Setup, fresh local TEIDs |
| G7 DRB setup | PASS (component) | RRC configuration + DrbRuntime |
| G8 DRB/EBI/E-RAB mapping | PASS | identity = E-RAB = DRB; two-EBI test |
| G9 UE PDCP data plane | PASS (component) | DRB12/EEA2, both directions |
| G10 eNB PDCP data plane | PASS (component) | same, opposite direction |
| G11 DRB RLC data handling | PASS (component) | accepted RLC AM; UM not implemented |
| G12 Uu DRB transport | PASS (component) | DTCH over two real UDP sockets |
| G13 UL GTP-U | PASS (component) | real G-PDU to 127.0.0.9:2152 |
| G14 DL GTP-U | PASS (component) | real G-PDU back through the DRB |
| G15 TEID lifecycle | PASS | fresh allocator, retirement, retired/unknown classification |
| G16 UE TUN UL/DL | PARTIAL | privileged legacy real-TUN round trip PASS; the default-bearer work DRB-to-TUN NOT_EXECUTED |
| G17 Core TUN UL/DL | NOT_EXECUTED | no PGW endpoint; legacy S1-U round trip PASS |
| G18 UL IP traffic | PASS (component) | payload equality |
| G19 DL IP traffic | PASS (component) | payload equality |
| G20 ECM-IDLE bearer context | PASS | EPS context retained; access transport destroyed |
| G21 Service Request bearer restoration | PASS | control plane (the ECM-IDLE work) + DRB component restoration |
| G22 post-restoration UL/DL | PASS (component) / NOT_EXECUTED (production process) | `lte/drb/ecm-idle` |
| G23 MTU/segmentation/error handling | PASS | oversize refused; AM reassembly |
| G24 failure scenarios | PASS | section 8 matrix |
| G25 the SRB1 attach work/the detach work/the ECM-IDLE work regression | PASS | two-process 14/14, 243 assertions |
| G26 LTE/NR full regression | PASS | local 1019/1019 on every build; cloud run 45378199682 7/7 |
| G27 GCC/Clang/Sanitizer/Coverage | PASS | section 9; cloud GCC/Clang/ASan/Coverage jobs success |
| G28 two/multi-process user plane | NOT_EXECUTED | control-plane two-process only |
| G29 GitHub CI blocking gate | PASS | `Production DRB GTP-U User Plane (deterministic, blocking)` succeeded in run 45378199682 |
| G30 AGENTS.md and docs | PASS | `AGENTS.md`, `docs/user-plane/lte-production-ue-drb.md` |
| G31 capability governance | PASS | eight new assessments, two deliberately false |
| G32 exact-SHA GitHub CI | PASS | run 45378199682 on `b83b36c`, 7/7 jobs success |
| G33 final report | PASS | this file |

Two expected values were updated rather than tests deleted:
`test/lte/handover_live_ingress.cpp` counts 45 assessments (37 + 8 new) and
`test/lte/rrc_paging.cpp` corrupts the channel to `DTCH + 1` because `DTCH` is now
a valid logical channel. Both changes preserve the original intent.
