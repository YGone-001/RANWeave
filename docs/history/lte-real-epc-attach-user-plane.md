# Real Open5GS EPC integration: production UE Attach and bidirectional user plane

- Branch: `develop`
- Starting SHA: `8b54dfe41350e40af7f0a34ee98c59535cc9e1b6`
- Final commit: `3ac2b88ad855464d360333fc006f2be778452234` (`feat: accept the production ue attach against a live epc`)
- Exact-SHA CI: run [45555233958](https://github.com/YGone-001/RANWeave/actions/runs/45555233958), all 8 jobs success (2026-11-25)
- Date: 2026-11-25
- Records: `docs/operations/lte-open5gs-epc-integration.md`, `docs/operations/lte-open5gs-live-acceptance.md`, `docs/history/lte-real-epc-integration-baseline-audit.md`
- Evidence: `docs/history/evidence/real-epc-integration/` (git-ignored)

## 1. Final conclusion

```text
ENGINEERING_CODE_DELIVERY                         = PASS
OPEN5GS_EPC_ENVIRONMENT_ACCEPTANCE                = PASS
OPEN5GS_S1_MME_SCTP_ACCEPTANCE                    = PASS
OPEN5GS_S1_SETUP_ACCEPTANCE                       = PASS
OPEN5GS_EPS_ATTACH_ACCEPTANCE                     = PASS
OPEN5GS_EPS_AKA_ACCEPTANCE                        = PASS
OPEN5GS_NAS_SECURITY_ACCEPTANCE                   = PASS
OPEN5GS_DEFAULT_EPS_BEARER_ACCEPTANCE             = PASS
OPEN5GS_INITIAL_CONTEXT_SETUP_ACCEPTANCE           = PASS
OPEN5GS_E_RAB_DRB_ACCEPTANCE                      = PASS
OPEN5GS_UE_IP_ASSIGNMENT_ACCEPTANCE               = PASS
OPEN5GS_S1U_GTPU_ACCEPTANCE                       = PASS
OPEN5GS_UL_GTPU_ACCEPTANCE                        = PASS
OPEN5GS_DL_GTPU_ACCEPTANCE                        = PASS
OPEN5GS_UL_IP_ACCEPTANCE                          = PASS
OPEN5GS_DL_IP_ACCEPTANCE                          = PASS
OPEN5GS_BIDIRECTIONAL_USER_PLANE_ACCEPTANCE       = PASS
OPEN5GS_UL_IPERF3_ACCEPTANCE                      = PASS
OPEN5GS_DL_IPERF3_ACCEPTANCE                      = PASS
OPEN5GS_ATTACH_DETACH_ACCEPTANCE                  = PASS
OPEN5GS_ECM_IDLE_SERVICE_REQUEST_ACCEPTANCE       = PARTIAL (no controlled live network release)
OPEN5GS_FAILURE_INJECTION_ACCEPTANCE              = PARTIAL (abnormal-exit SRB reuse; no live MME restart)
OPEN5GS_RESOURCE_CLEANUP_ACCEPTANCE               = PASS
LTE_512_UE_SCALE_ACCEPTANCE                       = NOT_IN_SCOPE / false
LTE_SINGLE_UE_1GBPS_ACCEPTANCE                    = NOT_IN_SCOPE / false
```

The production `lte-ue` and `lte-enb` now genuinely register to the live
Open5GS EPC and carry real bidirectional IP through the live SGW-U/PGW-U. This
is a simulated-Uu result, not a real RF air interface, not a live S1 handover
and not a 1 Gbps result.

## 2. Git identity

| Item | Value |
|---|---|
| Starting SHA | `8b54dfe41350e40af7f0a34ee98c59535cc9e1b6` |
| Final SHA | `3ac2b88ad855464d360333fc006f2be778452234` |
| Branch | `develop` |
| origin/develop | `8b54dfe` at the start; `3ac2b88` after push |
| origin/master | `4f45e18f80b0684f7d6e29f1fea0f579e9243d68` (frozen) |
| Worktree | clean at the start; no reset/clean/overwrite used |
| Parent CI | run `45542203055` on `8b54dfe`: 8/8 success |
| the real-EPC work CI | run `45555233958` on `3ac2b88`: 8/8 success |

## 3. Open5GS environment

- xCloud Open5GS **2.8.0**, source install `/usr/local/src/xcloud-5gs/install`;
  running `mmed`, `hssd`, `sgwcd`, `sgwud`, `smfd`, `pcrfd`, `upfd` plus the
  5G set.
- MME SCTP `10.10.0.139:36412`, PLMN 460/02, TAC 1 and 2, GUMMEI group 2 /
  code 1, name `xcloud-mme0`.
- SGW-U GTP-U `10.10.0.139:2152`; SMF/PGW-U `127.0.0.4`; UPF `127.0.0.7`.
- HSS MongoDB `xcloud`, 1000 subscribers; the designated test subscriber exists
  with matching K/OPc/AMF (compared in memory, never printed).
- APN `cmnet`, pool `10.45.0.0/16`, gateway `10.45.0.1` (`ogstun`), MTU 1400.
- Active sessions before the real-EPC work: 5 (the owner's); after cleanup: 5.

No EPC service was restarted, reconfigured or modified; no subscriber was
created, changed or deleted; no existing interface or route was altered.

## 4. S1-MME / SCTP

- Real SCTP association from the production eNB (`src/lte/enb/app.cpp`,
  `sctp::SctpClient`, PPID 18), 10 inbound / 10 outbound streams.
- Valid S1 Setup Response with `ServedGUMMEIs[0]` 460/02 group 0x0002 code 0x01,
  MME name `xcloud-mme0`; the association epoch was bound to the multiplexer.
- On the live scope: S1 Setup, Initial UE Message, Downlink/Uplink NAS
  Transport, Initial Context Setup Request/Response, UE Context Release
  Command/Complete. No live S1 handover was attempted (the handover
  prerequisites remain false).

## 5. NAS / EPS Attach

Observed on the production UE against the live MME:

```
Attach Request
Authentication Request / Response (real EPS AKA)
Security Mode Command / Complete (EIA2/EEA0, MAC verified)
Attach Accept: default EPS bearer EBI=5 QCI=9 APN=cmnet, real PDN IPv4
Attach Complete
EPS_REGISTERED, DEFAULT_BEARER_SIGNALING_COMPLETE, TUN_READY
```

The first attempt with a stale UE-side SQN failed closed (`AUTN SQN is stale`);
setting the test UE's initial SQN to 0 (no HSS change) produced the genuine AKA.
The MME sent protected EMM message type 97 (GUTI Reallocation) after the attach;
the production UE ignores it, which is recorded as a gap.

## 6. E-RAB / DRB

- Real Initial Context Setup decoded: MME/eNB S1AP identities, NAS PDU,
  SecurityKey, one E-RAB with QCI 9 and the SGW-U transport address/TEID.
- The eNB allocated its own local S1-U TEID via the registry allocator and
  advertised it in the ICS Response; no deterministic TEID is reused.
- The production RRC bridge sent the RRCConnectionReconfiguration over SRB1;
  the UE established the DRB12 PDCP and LTE RLC AM and acknowledged; the eNB
  answered the MME.
- EBI 5 = E-RAB identity = DRB identity; QCI 9; APN `cmnet`; the default bearer
  was established first.

## 7. GTP-U and PDN

- UL: UE TUN -> bearer/TFT -> PDCP -> RLC AM -> Uu -> eNB DRB -> S1uEndpoint ->
  a real G-PDU to the live SGW-U `10.10.0.139:2152` with the bearer's SGW TEID.
- DL: the live PGW-U/ogstun -> SGW-U -> the G-PDU to the eNB's advertised
  F-TEID (`10.99.0.2:2152`) -> eNB DRB -> UE TUN.
- The PDN address came from the live Attach Accept: 10.45.0.168, .170, .171,
  .172, .173, .174, .175, .176 across runs; no fixed 10.45.0.2.
- Current-code user-plane session counters: UE/eNB UL 83,438 packets /
  73,412,376 B; DL 86,814 / 81,451,772 B; eNB S1-U send-drops 0; UE
  application drops 0 (malformed 5 = non-IPv4/MTU kernel traffic); UE Uu drops
  0; eNB Uu drops 0; eNB S1-U receive drops 66; SGW-U GTP-U receive drops 9
  cumulative.

## 8. End-to-end communication

| Test | Result |
|---|---|
| ICMP UL/DL 64 B | 4/4 each, 0% loss, 1.6-3.1 ms |
| ICMP UL/DL 1400-byte IP (1372 payload) | 3/3 each, 0% loss, 2.5-5.3 ms |
| UDP UL/DL 64 B x100 | 100/100 each, loss/duplicate/ooo/corrupt 0 |
| UDP UL/DL 1372 B x100 | 100/100 each, 0% loss |
| TCP UL/DL 256 KiB | hash 3965492677 equal in both directions |
| UL iperf3 30 s (current code) | 66.5 MB, 18.6 Mbit/s sender / 17.9 receiver, 44 retx |
| DL iperf3 30 s (current code) | 72.6 MB, 20.3 Mbit/s sender / 20.2 receiver, 33 retx |
| Bidirectional 10 s, 5 Mbit/s each (current code) | UL 5.03/5.03, DL 5.03/5.03 Mbit/s, then clean Detach |

Earlier run on the same live EPC: UL 69.0 MB / 19.3 Mbit/s, DL 69.9 MB /
19.5 Mbit/s, simultaneous 30 s UL+DL 5.03/4.99 Mbit/s. The 1400-byte UDP
**payload** case (1428-byte IP) was rejected as MTU-exceeding; the 1372-byte
payload passes and is the correct near-MTU test.

Per-second curves, logs and PCAPs are in the evidence directory.

## 9. Lifecycle

- Three `Attach -> default bearer -> DRB -> UL/DL ICMP -> Detach` cycles (fresh
  test eNB each) used .171/.172/.173; all pings 0% loss; every Detach returned
  the MME/SMF session count to 5.
- Two further cycles on the **same eNB after a clean Detach** used .174/.175 and
  returned to 5, proving repeated Attach on one eNB for the clean path.
- An earlier abnormal SIGTERM of the data UE left the eNB's SRB RLC state; three
  subsequent Attach attempts on that same eNB timed out. A clean Detach/fresh
  eNB clears it. This is reported as a limitation (G27 PARTIAL), not a pass.

## 10. Failure injection

- **SGW-U exit / MME restart:** not executed; the prompt forbids restarting the
  live EPC and no isolated replica exists. NOT_EXECUTED.
- **Abnormal UE exit:** executed accidentally and then deliberately; the eNB
  retains the SRB state and a same-eNB reconnect fails until a Detach or eNB
  restart. Bounded, but not recovered; PARTIAL.
- **Clean Detach / duplicate attach:** verified; session count and TEIDs return
  to baseline.
- The user-plane reliability work deterministic failure injection remains the evidence for Uu peer exit,
  UE TUN loss and SGW-U invisibility; those were not re-run against the live
  EPC.

## 11. PCAP

`docs/history/evidence/real-epc-integration/` (git-ignored) contains bounded
`S1-MME/S1-U` (`s1-d8.pcap`), simulated-Uu (`uu-d8.pcap`) and UE TUN
(`tun-d8.pcap`) captures from the current-code run, plus attach/lifecycle logs.
The captures correlate the SCTP stream, GTP-U TEIDs and the UE PDN address.
They contain S1AP/NAS/GTP-U payloads but no long-term K/OPc.

## 12. CI

- The five-job deterministic matrix and the TUN end-to-end work/the user-plane reliability work blocking jobs ran on the real-EPC work
  exact SHA `3ac2b88` in run `45555233958`: **8/8 jobs success**
  (2026-11-25T05:40-05:48Z). The parent SHA `8b54dfe` had passed 8/8 in run
  `45542203055`.
- There is **no live Open5GS job** in GitHub-hosted CI: the hosted runners have
  no EPC. The live acceptance is local evidence; the live CI is NOT_EXECUTED
  and no deterministic job is labelled live.

### Remote CI jobs (run 45555233958, `3ac2b88`)

| Job | Conclusion |
|---|---|
| Build and test (gcc) | success |
| Build and test (clang) | success |
| Test (ASan + UBSan) | success |
| Coverage | success |
| Privileged LTE Mobility TUN Integration | success |
| Production DRB GTP-U User Plane (deterministic, blocking) | success |
| Production UE DRB TUN End-to-End User Plane (multi-process, blocking) | success |
| Production UE EPS lifecycle (two processes) | success |

## 13. Capability matrix

| Capability | Value | Evidence |
|---|---|---|
| `LTE_OPEN5GS_ATTACH_ACCEPTED` (registry) | **true** | production UE/eNB, real MME/HSS, AKA, NAS security, default bearer, ICS, E-RAB, real IP, Attach Complete |
| `LTE_OPEN5GS_S1_MME_SCTP_READY` | true (documented) | real SCTP association and S1 Setup |
| `LTE_OPEN5GS_S1_SETUP_ACCEPTED` | true (documented) | S1 Setup Response 460/02 |
| `LTE_OPEN5GS_EPS_AKA_ACCEPTED` | true (documented) | Authentication Request/Response |
| `LTE_OPEN5GS_NAS_SECURITY_ACCEPTED` | true (documented) | EIA2/EEA0 MAC verified |
| `LTE_OPEN5GS_DEFAULT_BEARER_ACCEPTED` | true (documented) | EBI 5 QCI 9 cmnet |
| `LTE_OPEN5GS_E_RAB_ACCEPTED` | true (documented) | real ICS/E-RAB/DRB |
| `LTE_OPEN5GS_S1U_GTPU_ACCEPTED` | true (documented) | real SGW-U UL/DL counters |
| `LTE_OPEN5GS_UL_USER_PLANE_ACCEPTED` | true (documented) | ICMP/UDP/TCP/iperf UL |
| `LTE_OPEN5GS_DL_USER_PLANE_ACCEPTED` | true (documented) | ICMP/UDP/TCP/iperf DL |
| `LTE_OPEN5GS_BIDIRECTIONAL_USER_PLANE_ACCEPTED` | true (documented) | simultaneous 5/5 Mbit/s |
| `LTE_OPEN5GS_DETACH_ACCEPTED` | true (documented) | 3 + 2 cycles, sessions back to 5 |
| `LTE_OPEN5GS_ECM_IDLE_SERVICE_REQUEST_ACCEPTED` | false | no controlled live network release |
| `LTE_SINGLE_UE_1GBPS_ACCEPTED` | false | not attempted |
| `LTE_512_UE_SCALE_ACCEPTED` | false | separate campaign; not the real-EPC work |

The detailed the real-EPC work names are documented here and in the integration record; the
live-handover enum was not widened. `LTE_OPEN5GS_ATTACH_ACCEPTED` was promoted
to true with its evidence and its test assertion updated.

## 14. Unfinished items

1. Live ECM-IDLE / Service Request (no controlled network release).
2. Abnormal UE exit leaves the eNB SRB context; no reset on a new RRC
   connection.
3. GUTI Reallocation (EMM type 97) is ignored.
4. The eNB Uu is loopback-only; the test eNB/UE share a namespace.
5. Live EPC SGW-U/eNB S1-U receive-queue drops (9/66 cumulative at ~19 Mbit/s);
   classified, not eliminated.
6. Live SCTP/SGW-U failure injection not executed (no EPC restart allowed).
7. 512-UE and 1 Gbps remain separate, unclaimed phases.
8. The live EPC is a debug build; its ~19-20 Mbit/s is not the UE/eNB limit.

## 15. Next phase

the multi-UE programme multi-UE architecture / 512 scale and D11 single-UE 1 Gbps; then NR/5GC. The
performance roadmap remains the authority for P1/P2 and is not advanced by this
integration.

## the real-EPC work gates

| Gate | Status | Evidence |
|---|---|---|
| G1 Git baseline | PASS | `8b54dfe`, clean start, develop only |
| G2 historical audit | PASS | the real-EPC work baseline integration audit |
| G3 environment audit | PASS | `open5gs-environment.json` |
| G4 S1-MME SCTP | PASS | real association, 10/10 streams |
| G5 S1 Setup | PASS | S1 Setup Response 460/02 |
| G6 Initial UE Message | PASS | eNB SRB1 binding + live MME Attach |
| G7 EPS Attach Request | PASS | UE/MME logs |
| G8 real EPS AKA | PASS | Authentication Request/Response |
| G9 NAS security | PASS | EIA2/EEA0 |
| G10 ESM / APN | PASS | cmnet default bearer |
| G11 default EPS bearer | PASS | EBI 5 QCI 9 |
| G12 Initial Context Setup | PASS | real ICS decode/answer |
| G13 E-RAB / DRB | PASS | DRB configured/ready |
| G14 UE IP assignment | PASS | 10.45.0.168-.176, no fixed address |
| G15 real S1-U GTP-U | PASS | live SGW-U counters |
| G16 real UL GTP-U | PASS | UL ICMP/UDP/TCP/iperf |
| G17 real DL GTP-U | PASS | DL ICMP/UDP/TCP/iperf |
| G18 UL ICMP | PASS | 0% loss |
| G19 DL ICMP | PASS | 0% loss |
| G20 UL UDP/TCP | PASS | 0 loss / hash equal |
| G21 DL UDP/TCP | PASS | 0 loss / hash equal |
| G22 UL iperf3 | PASS | 18.6/17.9 Mbit/s, 30 s |
| G23 DL iperf3 | PASS | 20.3/20.2 Mbit/s, 30 s |
| G24 bidirectional | PASS | 5.03/5.03 both ways, clean Detach |
| G25 Attach/Detach cycles | PASS | 3 cycles + same-eNB 2, sessions 5 |
| G26 ECM-IDLE/Service Request | PARTIAL | no controlled live network release |
| G27 SCTP/GTP-U failure | PARTIAL | abnormal-exit SRB reuse; live EPC restart not allowed |
| G28 resource cleanup | PASS | sessions 5; namespace/veth/TUN/processes removed |
| G29 the ECM-IDLE work-the user-plane reliability work regression | PASS | full suite 1020/1020; the TUN end-to-end work 79/79; the user-plane reliability work CI 8/8 |
| G30 full regression | PASS | 1020/1020 serial |
| G31 GCC/Clang/Sanitizer/Coverage | PASS | exact-SHA CI run `45555233958`: gcc, clang, ASan+UBSan, Coverage all success |
| G32 GitHub CI | PASS | run `45555233958` on `3ac2b88`; 8/8 jobs success; the live EPC job is NOT_EXECUTED (no hosted EPC) |
| G33 AGENTS/docs | PASS | integration/live records and AGENTS the real-EPC work section |
| G34 capability governance | PASS | registry promotion with evidence |
| G35 final report | PASS | this document |

## Test baseline

- GCC Release serial `ctest`: **1020/1020 passed**, 0 failed.
- Live ingress capability suite: 13/13, 331 assertions.
- the TUN end-to-end work privileged three-process acceptance: 79/79 on the user-plane reliability work code.
- Parent exact-SHA CI `8b54dfe`: 8/8 success (run `45542203055`).
- the real-EPC work exact-SHA CI `3ac2b88`: 8/8 success (run `45555233958`).
- The real-EPC work commit changes the capability assessment, its test assertion and the
  records only; the live acceptance itself used the production binaries built
  from `8b54dfe` plus that capability change.

## Reproduce

The live procedure and its isolation/security rules are in
`docs/operations/lte-open5gs-epc-integration.md` and `docs/operations/lte-open5gs-live-acceptance.md`.
Only the designated test subscriber, a mode-600 private config, an isolated
namespace and a temporary veth are used; the live EPC is never restarted or
reconfigured. The deterministic command remains:

```bash
./cmake-build-release/nr-tests --no-version --test-case="lte/handover/live*"
sudo unshare --net --mount --pid --fork --mount-proc -- bash -c '
  ip link set lo up
  export RANWEAVE_RUN_PRIVILEGED_TUN_TESTS=1
  ./cmake-build-release/nr-tests --no-skip \
    --test-case="lte/d7/acceptance: the production ue carries tun ip traffic over drb and gtpu end to end"'
```
