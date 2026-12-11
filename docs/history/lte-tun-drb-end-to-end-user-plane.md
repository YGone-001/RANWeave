# Production UE TUN-backed DRB end-to-end user plane

## 1. Final conclusion

| Subject | Result |
|---|---|
| ENGINEERING_CODE_DELIVERY | DELIVERED |
| PRODUCTION_UE_TUN_ACCEPTANCE | PASS (real Linux TUN in a private namespace, privileged acceptance) |
| PRODUCTION_UE_DEFAULT_EPS_BEARER_ACCEPTANCE | PASS |
| PRODUCTION_UE_DRB_ACCEPTANCE | PASS (production UE builds DRB/PDCP/RLC from the RRC configuration) |
| PRODUCTION_UE_PDCP_RLC_ACCEPTANCE | PASS (DRB12/EEA2, RLC AM; sustained iperf3 stress exposed and fixed the AM PDU bound) |
| PRODUCTION_UE_UU_DTCH_ACCEPTANCE | PASS |
| PRODUCTION_SGW_UPGW_ACCEPTANCE | PASS (independent deterministic process, real GTP-U and Core TUN) |
| PRODUCTION_UE_UL_GTPU_ACCEPTANCE | PASS |
| PRODUCTION_UE_DL_GTPU_ACCEPTANCE | PASS |
| PRODUCTION_UE_UL_TUN_IP_ACCEPTANCE | PASS (ICMP, UDP, TCP payloads reach the Core TUN) |
| PRODUCTION_UE_DL_TUN_IP_ACCEPTANCE | PASS |
| PRODUCTION_UE_BIDIRECTIONAL_IP_ACCEPTANCE | PASS |
| PRODUCTION_UE_ICMP_ACCEPTANCE | PASS |
| PRODUCTION_UE_UDP_ACCEPTANCE | PASS |
| PRODUCTION_UE_TCP_ACCEPTANCE | PASS (256 KiB in each direction, hash equality) |
| PRODUCTION_UE_IPERF3_BASELINE_ACCEPTANCE | **PARTIAL** (UL first-interval peak 76.5–82.8 Mbit/s, then the sustained TCP flow stalled; DL iperf3 did not establish; no throughput is claimed) |
| PRODUCTION_UE_ECM_IDLE_BEARER_RESTORATION_ACCEPTANCE | PASS (network release, compact Service Request, fresh TEIDs, same EBI) |
| PRODUCTION_UE_POST_RESTORATION_TRAFFIC_ACCEPTANCE | PASS (ICMP/UDP resumed after the restoration) |
| DETERMINISTIC_MULTI_PROCESS_USER_PLANE_ACCEPTANCE | PASS (3 OS processes, 2 network namespaces) |
| REAL_OPEN5GS_ATTACH_ACCEPTANCE | NOT_EXECUTED |
| LTE_512_UE_SCALE_ACCEPTANCE | NOT_EXECUTED |
| LTE_SINGLE_UE_1GBPS_ACCEPTANCE | NOT_EXECUTED |

The acceptance is not a component test: the production `lte-ue` executable read
from a real Linux TUN and the packet crossed the real DRB/PDCP/RLC AM, the Uu
UDP socket, the production eNB `S1uEndpoint`, a real GTP-U G-PDU and the
deterministic SGW-U/PGW-U into a real Core TUN, and returned the other way.

## 2. Git identity

- Starting SHA: `b83b36c3cc0e6f4f86e656794d7af17dd9e9babd`
- Branch: `develop`
- origin/develop at start: `b83b36c3cc0e6f4f86e656794d7af17dd9e9babd`
- origin/master: `4f45e18` (frozen)
- Worktree at start: clean
- Final commit: `81e34a3a49220538d7c7c7f0823f3a8bd5789a71`
  (`feat: carry production ue tun traffic over drb and a deterministic sgw`)
- origin/develop: `81e34a3a49220538d7c7c7f0823f3a8bd5789a71` (pushed)
- Worktree after the commit: clean
- Exact-SHA GitHub Actions: run `45526572637`, workflow `Test`, 8/8 jobs SUCCESS

## 3. Architecture

```
netns d7ran-<pid>                         netns d7core-<pid>
production lte-ue                         deterministic SGW-U / PGW-U
  NAS/ESM, UE TUN 10.45.0.2                 GTP-U 192.168.77.2:2152
  bearer/TFT selection                      Core TUN 10.45.0.1
  DRB, PDCP DRB12, RLC AM                   route 10.45.0.2/32 -> Core TUN
  Uu UDP 127.0.0.1:<port>
production EnbMultiplexer
  EnbRrcBridge, DRB, S1uEndpoint
  S1-U 192.168.77.1:2152
  deterministic MME (S1AP codec)
        \________ veth 192.168.77.0/24, GTP-U UDP :2152 ________/
```

New source:

- `tools/lte-uu-user-plane-peer.cpp` — production `EnbMultiplexer` + deterministic
  MME: EPS AKA, NAS security, Attach, Initial Context Setup, UE Context Release,
  Service Request, and the bearer map written from the eNB's own ICS Response.
- `tools/lte-uu-sgw-peer.cpp` — deterministic SGW-U/PGW-U: real GTP-U UDP,
  TEID/bearer map, real Core TUN, UL/DL counters, retired TEID classification.
- `tools/lte-uu-traffic-probe.cpp` — real UDP echo/client and TCP echo/client
  with sequence, length, FNV payload hash, loss/duplicate/order/corrupt and RTT.
- `test/lte/production_uu_user_plane.cpp` — the privileged three-process
  acceptance (netns/veth/TUN setup, traffic, ECM-IDLE restoration, PCAP, cleanup,
  sentinels).
- UE `user-plane` lifecycle scenario; deferred DRB configuration until the TUN
  exists; DRB RLC ticks; bounded Uu drain; `DrbAmMaxPduBytes` normalization.
- Uu Service Request reuses the retained `UeRegistry` entry; the multiplexer
  delegates a Uu UE Context Release to the bridge.
- `S1AP DecodeInitialContextSetupResponse` so the deterministic MME learns the
  eNB's real S1-U TEID and address.

## 4. Data paths

UL:

```
UE TUN -> production app (IP validation, bearer/TFT) -> DRB PDCP (DRB12/EEA2)
  -> RLC AM -> Uu DTCH (UDP loopback) -> eNB RLC AM -> eNB PDCP
  -> production S1uEndpoint -> GTP-U G-PDU -> veth :2152 -> SGW-U
  -> Core TUN -> Linux IP stack
```

DL is the exact reverse. The UE IP is the Attach Accept PDN address (10.45.0.2);
the Core TUN address is 10.45.0.1 and its route to 10.45.0.2/32 is what makes a
kernel-generated core packet enter the SGW-U and be encapsulated.

## 5. Multi-process evidence

From the final acceptance summary (`docs/history/evidence/tun-drb-end-to-end/traffic-summary.json`):

| Process | PID (namespace-local) | Binary | Namespace | Endpoint |
|---|---|---|---|---|
| UE | 22 | `lte-ue` | d7ran | Uu UDP :46890, TUN `d7ue0` 10.45.0.2/32 |
| eNB/MME | 20 | `lte-uu-user-plane-peer` | d7ran | Uu :46890, S1-U 192.168.77.1:2152 |
| SGW/PGW | 19 | `lte-uu-sgw-peer` | d7core | GTP-U 192.168.77.2:2152, Core TUN `d7core0` 10.45.0.1/32 |

All three exited with status 0 through their own clean shutdown; the test's
destructor removed both namespaces, the veth and the TUNs, and the CI job also
asserts that no process and no `d7ran-*` namespace remain. Exit statuses and
logs: `ue.log`, `enb.log`, `sgw-upgw.log` under the evidence directory.

## 6. Data communication evidence

- ICMP: UE→Core and Core→UE, 56-byte and 1400-byte payloads, `0% packet loss`,
  3/3 replies each way.
- UDP: sequenced payloads with length and FNV hash, both directions, 64-byte and
  1400-byte payloads; `loss=0 duplicate=0 out_of_order=0 corrupt=0` on every
  checked client. Echo servers counted the same packets.
- TCP: a 256 KiB deterministic payload in each direction through a real TCP
  echo; `result=COMPLETE` and `expected_hash == actual_hash` on both.
- iperf3: attempted with `-t 5 --forceflush`. UL reached ~76.5–82.8 Mbit/s in
  the first interval and then the sustained TCP flow stalled (the raw log shows
  zero-transfer intervals with a collapsed window); the DL connection did not
  establish. The baseline is **PARTIAL** and no rate beyond the observed first
  interval is claimed.
- Counters (final SGW-U): UL 8,880 packets / 13,058,237 bytes; DL 5,274 packets /
  822,435 bytes; `malformed=0`, `wrong_peer=0`, `wrong_source=0`,
  `wrong_destination=0`, `unknown_teid=1` (an early pre-map frame, absorbed by
  the immediate map re-read), `retired_teid` grows on restoration.
- The production UE reports the same path: `DRB user-plane statistics` with UL
  and DL bytes, `configurations=2` (the restoration rebuilt them) and its DRB RLC
  counters. Under the iperf3 stress the UE counted DRB app drops (177 in one
  run) while the checked ICMP/UDP/TCP payloads still passed; this is recorded,
  not hidden.
- CPU/memory (process-lifetime samples at exit, 100 Hz): UE 1.13 s / VmHWM
  9,324 KiB; eNB 1.78 s / 8,920 KiB; SGW 0.66 s / 4,536 KiB. These are lifetime
  samples, not per-iperf-window CPU.

## 7. PCAP

Generated with `tcpdump` inside the namespaces (git-ignored):

| File | Interface / direction | Size |
|---|---|---|
| `uu.pcap` | d7ran loopback, UDP :uuPort (Uu envelope) | 14,886,774 B |
| `s1u-gtpu.pcap` | d7ran veth, UDP :2152 (GTP-U UL+DL) | 12,204,706 B |
| `ue-tun.pcap` | UE TUN `d7ue0` (IP packets) | 12,296,786 B |
| `core-tun.pcap` | Core TUN `d7core0` (IP packets) | 11,876,812 B |

The GTP-U capture shows the real header/TEID: generation 1 SGW TEID
`0x51000001`, generation 2 SGW TEID `0x52000002` after the restoration; the eNB
TEID changes as well. Payload equality is established by the probe hashes and
the counters, not by the capture alone. No key material is written to any
evidence file.

## 8. ECM-IDLE restoration

1. Attach, default EPS bearer EBI 5, IPv4 10.45.0.2, DRB active, UL/DL traffic.
2. The deterministic MME sends a UE Context Release Command; the production
   multiplexer delegates to the bridge, which sends the real
   RRCConnectionRelease and one Release Complete. The eNB retires the local
   TEID; the UE enters ECM-IDLE with EMM-REGISTERED, NAS security and the EPS
   bearer context retained; the DRB/PDCP/RLC entities are destroyed.
3. The UE sends the compact Service Request in RRCConnectionSetupComplete on a
   new RRC connection; the MME verifies the short MAC at the advanced COUNT and
   sends a new Initial Context Setup with a new KeNB.
4. The eNB binds a fresh local TEID and writes map generation 2 with a fresh
   SGW TEID `0x52000002`; the SGW retires the generation-1 TEID. The UE rebuilds
   the DRBs with fresh K_UPenc and sends READY at the advanced access epoch.
5. Post-restoration ICMP and UDP traffic passes on the same EBI; the old SGW TEID
   is classified as retired and the old eNB TEID no longer resolves.

Evidence: `peer.result` (`ics_responses=2`, `release_complete=1`,
`service_request_verified=1`, `context_restored=1`, `map_generation=2`),
`sgw.result` (`map_updates=2`, `active_generation=2`,
`retired_teids=1358954497`), `bearer.map` generation 1 and 2, and the UE's
ECM-IDLE/restoration log lines.

## 9. Failure scenarios

| Scenario | Result |
|---|---|
| Invalid EBI / DRB identity / logical channel | Refused by the RRC DRB codec (the default-bearer work tests) |
| Invalid TEID | Dropped/classified by S1uEndpoint / SGW-U (the default-bearer work + the TUN end-to-end work counters) |
| Old TEID data | Dropped as retired; never reaches the UE (the default-bearer work + the TUN end-to-end work restoration) |
| Wrong GTP-U peer / direction | Refused by S1uEndpoint / SGW-U / DrbRuntime (the default-bearer work tests) |
| Wrong UE IP | Refused by S1uEndpoint / SGW-U source/destination checks |
| Duplicate bearer/DRB setup | Refused, no duplicate resource (the default-bearer work tests) |
| Invalid/oversized PDCP SDU, RLC decode/reassembly | Refused/counted (the default-bearer work tests; AM entity) |
| Uu peer exit | NOT_EXECUTED for this process-level case; bounded UDP failure paths remain |
| SGW-U peer exit | NOT_EXECUTED at process level |
| UE TUN missing / Core TUN missing | The app's required TUN throws and the SGW reports FAILED; not exercised as a dedicated case |
| ECM-IDLE old-DRB data | No DRB exists; DTCH frames are dropped by the owner |
| Restoration failure | Timeout/failed READY keeps the bearer inactive (code path); not injected at process level |
| Cross-UE/TEID/UAF/double-free | No cross-UE path exists in the single-UE acceptance; the multi-UE the default-bearer work tests cover isolation |

The production-process failure injections are honestly PARTIAL; the default-bearer work protocol
refusals are exercised.

## 10. GitHub CI

New blocking job: `Production UE DRB TUN End-to-End User Plane (multi-process,
blocking)`. It installs `iproute2`, `tcpdump` and `iperf3`, builds the production
UE, the three tools and the tests, runs the skipped case with `--no-skip` inside
`unshare --net --mount --pid --fork --mount-proc`, and requires both sentinels,
the pass line, `traffic-summary.json`, the restored generation and retirement
markers, and no leftover process/namespace. The default-bearer work component job
`Production DRB GTP-U User Plane (deterministic, blocking)` remains.

Local results on the final tree: GCC Release 1020/1020, Clang 1020/1020,
ASan + UBSan 1020/1020 (no sanitizer finding), Coverage 1020/1020, the ECM-IDLE work
two-process 14/14 (243 assertions), legacy privileged TUN 1/1, the TUN end-to-end work privileged
acceptance 1/1 (78 assertions).

Exact-SHA GitHub Actions run (the acceptance bar):

- Workflow: `Test`, event `push`, branch `develop`, attempt 1
- Run ID: `45526572637`
- SHA: `81e34a3a49220538d7c7c7f0823f3a8bd5789a71`
- Status/conclusion: `completed` / `success`
- Created: `2026-11-25T01:33:08Z`, completed: `2026-11-25T01:40:16Z`
- URL: https://github.com/YGone-001/RANWeave/actions/runs/45526572637

| Cloud Job | Result |
|---|---|
| Build and test (gcc) | success |
| Build and test (clang) | success |
| Test (ASan + UBSan) | success |
| Coverage | success |
| Production UE EPS lifecycle (two processes) | success |
| Production DRB GTP-U User Plane (deterministic, blocking) | success |
| Production UE DRB TUN End-to-End User Plane (multi-process, blocking) | success |
| Privileged LTE Mobility TUN Integration | success |

The TUN end-to-end work job really ran the skipped multi-process acceptance: its
`Run the multi-process TUN user-plane acceptance` step is success, and the job's
`Upload evidence` step archived the evidence. All 8 jobs are blocking and all
succeeded on the exact pushed commit.

## 11. Capability matrix

Promoted to true on the TUN end-to-end work acceptance:

- `LTE_PRODUCTION_UE_DRB_READY`
- `LTE_PRODUCTION_UE_BIDIRECTIONAL_USER_PLANE_READY`

Already true and retained (the default-bearer work component / now production restoration evidence):

- `LTE_EPS_DEFAULT_BEARER_READY`
- `LTE_E_RAB_SETUP_READY`
- `LTE_PRODUCTION_PDCP_USER_PLANE_READY`
- `LTE_UU_DRB_USER_PLANE_READY`
- `LTE_S1U_GTPU_USER_PLANE_READY`
- `LTE_ECM_IDLE_BEARER_RESTORATION_READY`

Still false:

- `LTE_OPEN5GS_ATTACH_ACCEPTED`
- `LTE_512_UE_SCALE_ACCEPTED`
- `LTE_SINGLE_UE_1GBPS_ACCEPTED`
- `LTE_DEFAULT_BEARER_OVER_SRB1_READY` (historical misnomer)

## 12. Unfinished

- iperf3 sustained baseline (PARTIAL); the UL flow stalls after the first
  interval and the DL iperf3 does not establish. The TCP/UDP/ICMP acceptance
  still passes; the stall must be attributed before a throughput claim.
- Production-process failure injections (peer exit, TUN missing, restore
  failure) are PARTIAL.
- Real Open5GS Attach and live EPC user plane, 512-UE scale, single-UE 1 Gbps.
- RLC UM, IPv6/dual-stack, DRX, TAU, Recovery, standard DRB release
  (`drb-ToReleaseList`), the ECM-IDLE work duplicate Paging/Service Request/Context Restoration
  Response two-process cases and legacy Detach.

## 13. Next stage

Attribute the sustained TCP/iPerf stall (per-socket loss, TUN queue, UE loop
pacing and RLC window) with packet and drop accounting, then complete the
failure-injection matrix and a stable single-UE performance baseline. Only then
take on real Open5GS user-plane integration and the 512-UE/1 Gbps milestones.

## Appendix A — Gate status

| Gate | Status | Basis |
|---|---|---|
| G1 precise Git baseline | PASS | HEAD/origin/develop `b83b36c`, master `4f45e18`, clean |
| G2 the default-bearer work user-plane audit | PASS | `docs/history/lte-tun-drb-end-to-end-baseline-audit.md` |
| G3 production UE TUN integration | PASS | `lte-ue` creates and owns its TUN; privileged three-process acceptance |
| G4 UE IP/bearer association | PASS | PDN address from the Attach Accept, same TUN address and SGW UE IP |
| G5 Default EPS bearer | PASS | ESM activation + DRB user plane |
| G6 E-RAB/DRB mapping | PASS | explicit EBI/E-RAB/DRB mapping; same EBI across restoration |
| G7 UE PDCP production call | PASS | DRB12/EEA2 exercised by the production process |
| G8 UE RLC AM production call | PASS | AM with normalized PDU bound; STATUS/retransmission driven by ticks |
| G9 eNB DRB production call | PASS | `EnbMultiplexer` DRBs and counters |
| G10 Uu DTCH bidirectional | PASS | real UDP sockets, both directions |
| G11 independent SGW-U/PGW-U | PASS | `lte-uu-sgw-peer`, real GTP-U and Core TUN |
| G12 UL GTP-U | PASS | 8,880 G-PDUs in the final run |
| G13 DL GTP-U | PASS | 5,274 G-PDUs in the final run |
| G14 Core-side TUN | PASS | real `d7core0`, real kernel IP stack |
| G15 UE TUN UL | PASS | ICMP/UDP/TCP payloads reach the Core TUN |
| G16 UE TUN DL | PASS | Core TUN packets reach the UE TUN |
| G17 bidirectional IP integrity | PASS | payload hashes and counters |
| G18 ICMP both directions | PASS | 0% loss, 56 and 1400-byte payloads |
| G19 UDP both directions | PASS | sequence/hash/length, no loss/dup/order/corrupt |
| G20 TCP both directions | PASS | 256 KiB each way, hash equality |
| G21 iperf3 baseline | **PARTIAL** | UL first-interval peak; sustained flow stalled; DL not established; no fabricated number |
| G22 ECM-IDLE bearer release | PASS | RRC release, access DRB destroyed, EPS context retained |
| G23 Service Request bearer restore | PASS | compact SR, fresh TEIDs/keys, same EBI |
| G24 post-restoration UL/DL | PASS | ICMP/UDP resumed |
| G25 failure scenarios | **PARTIAL** | the default-bearer work protocol refusals covered; production-process injections not all run |
| G26 three/multi-process acceptance | PASS | 3 processes, 2 namespaces, 3 exit statuses 0 |
| G27 the SRB1 attach work/the detach work/the ECM-IDLE work/the default-bearer work regression | PASS | the ECM-IDLE work two-process 14/14, the default-bearer work suites |
| G28 LTE/NR full regression | PASS | Release/Clang/ASan/Coverage 1020/1020 |
| G29 GCC/Clang/Sanitizer/Coverage | PASS | GCC, Clang, ASan+UBSan and Coverage all 1020/1020 locally |
| G30 GitHub user-plane blocking CI | PASS | the TUN end-to-end work job and the default-bearer work job both success in run 45526572637 |
| G31 AGENTS.md and docs | PASS | `AGENTS.md`, `docs/user-plane/lte-production-ue-tun-user-plane.md` |
| G32 Capability matrix | PASS | two promotions on this acceptance; false flags retained |
| G33 exact-SHA GitHub CI | PASS | run 45526572637 on `81e34a3`, 8/8 jobs success |
| G34 final report | PASS | this file |
