# Multi-UE architecture and 512-UE scale acceptance

- Branch: `develop`
- Starting SHA: `3ac2b88ad855464d360333fc006f2be778452234`
- Final commit: `363544ba2f3207be411324bba221071646955370`
- Exact-SHA CI: run [45567709720](https://github.com/YGone-001/RANWeave/actions/runs/45567709720), all 8 jobs success (2026-11-25)
- Date: 2026-11-25
- Records: `docs/architecture/lte-multi-ue-architecture.md`, `docs/performance/lte-512-ue-scale-testing.md`, `docs/history/lte-multi-ue-architecture-baseline-audit.md`
- Evidence: `docs/history/evidence/512-ue-foundation/` (git-ignored)

## 1. Final conclusion

```text
ENGINEERING_CODE_DELIVERY                         = PASS
MULTI_UE_ARCHITECTURE_ACCEPTANCE                  = PASS (256 UEs, isolated EPC)
MULTI_UE_CONTEXT_ISOLATION_ACCEPTANCE             = PASS at 256 (EPC path; one-namespace caveat)
MULTI_UE_S1AP_ACCEPTANCE                          = PASS
MULTI_UE_NAS_SECURITY_ACCEPTANCE                  = PASS
MULTI_UE_BEARER_ISOLATION_ACCEPTANCE              = PASS
MULTI_UE_DRB_ACCEPTANCE                           = PASS
MULTI_UE_UU_TRANSPORT_ACCEPTANCE                  = PASS (loopback, association-routed)
MULTI_UE_TUN_IP_ACCEPTANCE                        = PARTIAL (source-policy routing in one namespace)
OPEN5GS_64_UE_SCALE_ACCEPTANCE                    = PASS
OPEN5GS_128_UE_SCALE_ACCEPTANCE                   = PASS
OPEN5GS_256_UE_SCALE_ACCEPTANCE                   = PASS
OPEN5GS_512_UE_ATTACH_ACCEPTANCE                  = BLOCKED_RESOURCE_LIMIT
OPEN5GS_512_UE_BEARER_ACCEPTANCE                  = BLOCKED_RESOURCE_LIMIT
OPEN5GS_512_UE_DRB_ACCEPTANCE                     = BLOCKED_RESOURCE_LIMIT
OPEN5GS_512_UE_DATA_PLANE_ACCEPTANCE              = BLOCKED_RESOURCE_LIMIT
OPEN5GS_512_UE_STABILITY_ACCEPTANCE               = BLOCKED_RESOURCE_LIMIT
OPEN5GS_512_UE_CONCURRENT_TRAFFIC_ACCEPTANCE      = NOT_EXECUTED
MULTI_UE_FAILURE_ISOLATION_ACCEPTANCE             = PASS (survivors) / PARTIAL (same-eNB reattach)
MULTI_UE_REATTACH_ACCEPTANCE                      = PARTIAL
MULTI_UE_RESOURCE_CLEANUP_ACCEPTANCE              = PARTIAL (isolated env cleaned; no 256 Detach pass)
LTE_512_UE_SCALE_ACCEPTANCE                       = BLOCKED_RESOURCE_LIMIT (false)
LTE_SINGLE_UE_1GBPS_ACCEPTANCE                    = NOT_IN_SCOPE (false)
```

**The multi-UE programme 512 target is not met.** The production Uu/DRB fleet was measured
at **256 simultaneous UEs** on this 6-core / 7.7 GiB host. A 512 fleet needs
about 4.4 GiB of UE RSS alone; only 2926 MB was available and starting it would
have crossed the memory reserve and risked the shared laboratory EPC. The
harness reported `BLOCKED_RESOURCE_LIMIT` and did not start. No deterministic
or extrapolated count is substituted for 512.

## 2. Git identity

| Item | Value |
|---|---|
| Starting SHA | `3ac2b88ad855464d360333fc006f2be778452234` |
| Final SHA | `363544ba2f3207be411324bba221071646955370` |
| Branch | `develop` |
| origin/develop | `3ac2b88` at start; the multi-UE programme head after push |
| origin/master | `4f45e18f80b0684f7d6e29f1fea0f579e9243d68` (frozen) |
| Worktree | clean at start; no reset/clean/overwrite |
| Parent CI | run `45555233958` on `3ac2b88`: 8/8 success |
| the multi-UE programme CI | run `45567709720` on `363544b`: 8/8 success |

## 3. Multi-UE architecture

- One production `lte-ue` process per UE owns NAS/ESM, bearer/TFT, TUN, PDCP
  and RLC AM. The 256 UEs were 256 real processes.
- `UeRegistry` owns the S1AP identity pair, E-RAB, local S1-U TEID, peer and
  access epoch per UE; `EnbMultiplexer::m_drbs` is keyed by radio UE id.
- One SCTP association (10 in/out streams) carries all 256 UE contexts; the
  eNB-UE-S1AP-ID/MME-UE-S1AP-ID pair routes every UE-associated message.
- One shared eNB Uu UDP socket; the envelope association plus the UE source
  port routes each UE's SRB/DRB frames. One shared S1-U socket; the local TEID
  and verified SGW peer route each bearer.
- EBI 5 / DRB 5 / E-RAB 5 is reused by every UE inside its own context; the
  local TEIDs are unique per bearer from the allocator, and the UE IPv4s are
  unique in the isolated pool.
- Per-UE TUN traffic uses `ip rule from <UE IP>` and a per-table route to the
  PDN test endpoint via that UE's TUN. A static route per UE would overwrite
  the previous route.
- The eNB now creates a fresh SRB context on a new RRC connection and releases
  a stale active access (retaining the EPS session, retiring old local TEIDs
  and destroying the old DRB) when the same radio identity reconnects.

## 4. UE scale

All values are from the isolated Open5GS instance, production binaries,
one test window. `Total` includes the earlier-stage UEs kept online; probes are
per-UE 5 x 1372-byte UDP payload (1400-byte IP) with a per-UE echo.

| Total UEs | New in stage | Attach | Default bearer | DRB | Unique IP | UL/DL smoke | Stability |
|---:|---:|---|---|---|---|---|---|
| 1 | 1 | PASS | PASS | PASS | 10.80.0.2 | 20/20, 50/50 | during run |
| 2 | 1 | PASS | PASS | PASS | 10.80.0.6/.7 | 20/20 each | during run |
| 4 | 2 | PASS | PASS | PASS | unique | 2/2 | during run |
| 8 | 6 | PASS | PASS | PASS | unique | 6/6 | during run |
| 16 | 14 | PASS | PASS | PASS | unique | 14/14 | during run |
| 32 | 30 | PASS | PASS | PASS | unique | 30/30 | during run |
| 64 | 62 | PASS | PASS | PASS | unique | 62/62 | MemAvailable 3678 MB |
| 128 | 64 | PASS | PASS | PASS | unique | 64/64 | MemAvailable 3419 MB |
| 256 | 128 | PASS | PASS | PASS | unique | 128/128 | MME/SMF 256, MemAvailable 3053 MB |
| 512 | - | BLOCKED | BLOCKED | BLOCKED | - | - | estimated 5120 MB > 2926 MB available |

Every probe reported zero loss, duplicate, out-of-order and corrupt. The 256
UEs stayed online while the 1020-case regression and the TUN end-to-end work privileged
acceptance ran (~10 minutes); their MME/SMF session count stayed 256 during
that window.

## 5. 512 UE attach

Not started. `tools/lte-multi-ue-scale.py` checks the target footprint against
`MemAvailable` and the declared reserve before the first spawn; on this host
the 512 estimate (9 MB/UE + 512 MB reserve) was 5120 MB against 2926 MB. The
command returned `BLOCKED_RESOURCE_LIMIT` and did not touch the EPC. There is
no 512 Attach p50/p95/p99 and no 512 bearer/DRB/IP/data/stability claim.

## 6. Multi-UE user plane

- 2-UE probe: each UE 20/20 at 1372 bytes; after killing UE2, UE1 stayed
  10/10 at 1372 bytes.
- Stage probes: 64 -> 62/62, 128 -> 64/64, 256 -> 128/128 (new UEs), with all
  earlier UEs already probed at their own stage. Total distinct UEs with a
  successful per-UE bidirectional probe: 256.
- No cross-UE delivery was observed in these probes: each echo carried its
  own UE address and the per-UE TUN received only its own flow.
- The test endpoint was the isolated PDN's ``10.98.0.1``, reached through the
  isolated PGW-U/UPF and the real S1-U, not a local echo into a UE TUN.
- 60-second concurrent 8/16/32/64 UE traffic was not executed; the per-UE
  smoke is the measured data plane. This gate is PARTIAL.

## 7. Stability

The 256 UEs remained online through the stage probes, the 1020-case full
regression and the TUN end-to-end work privileged acceptance (about 10 minutes), with MME and
SMF/PFCP at 256 and no batch release or process exit observed. A 512 10-minute
retention was not attempted (resource block). The 60-second concurrent-traffic
stability and the 256-UE production Detach pass were not executed.

## 8. Failure injection

- Single UE `SIGKILL` at 2 UEs: the surviving UE continued its 1372-byte UDP
  probe 10/10; the killed UE's eNB access became stale.
- Same-eNB reattach of the killed UE: still times out in the bridge/MME stale
  context path. The new SRB context and stale-access release are implemented,
  but insufficient; the gate is PARTIAL.
- A clean Detach on the same eNB works; a fresh eNB also works.
- Batch Detach of 256 and the remaining failure cases (Uu peer exit, bearer
  release, batch 8/32/64 failures) were not executed.

## 9. System performance

- Per production UE RSS: about 8.6 MiB idle at 2 UEs; the eNB about 8.5 MiB
  plus per-UE maps; the isolated EPC including its mongod about 480 MiB.
- Host: 6 cores, 7732 MB total; MemAvailable fell from 3772 MB to 3053 MB at
  256 UEs; no OOM, no swap exhaustion.
- The 512 fleet estimate of 9 MB/UE plus the 512 MB reserve exceeds the
  available memory; the harness stopped before spawning.
- CPU/FD distributions per UE and the 256-UE concurrent CPU profile were not
  captured beyond the harness/host sampling; the 512 resource gate is the
  measured blocker.

## 10. Open5GS

The isolated instance (2.8.0) ran HSS, MME, SGW-C, SGW-U, SMF, PCRF and UPF in
their own namespace, with the isolated mongod `xcloud_d10`, 512 generated
subscribers, `cmnet`, pool 10.80.0.0/16 and `d10tun`. At 256 UEs the MME
reported 256 sessions and the SMF/PFCP 256 active sessions; every UE had a
distinct PDN address. The shared laboratory EPC at 10.10.0.139 was not
restarted, reconfigured, stressed or modified, and the multi-UE programme created no session on
it; its MME session gauge was 5 at the audit and 4 at cleanup, both the owner's
own activity.

## 11. PCAP

Multi-UE PCAPs for the 256 fleet were **not generated**: the isolated test's
evidence is the per-UE probe results, the eNB/MME/SMF/UPF logs and the
environment JSON; a 256-flow capture would exceed the local evidence budget.
The real-EPC work S1-MME/S1-U/Uu/TUN PCAPs remain in the real-EPC work evidence directory. This is
reported as NOT_GENERATED, not as a captured multi-UE trace.

## 12. CI

- Full GCC Release `ctest`: **1020/1020 passed**.
- the TUN end-to-end work privileged acceptance: **79/79 passed** after the multi-UE programme code changes.
- The multi-UE programme exact-SHA GitHub run `45567709720` on `363544b` completed **8/8 jobs
  success** (2026-11-25T07:23-07:32Z). The parent `3ac2b88` run `45555233958`
  was 8/8.
- Hosted CI has no isolated Open5GS and cannot run the 256 live fleet; that
  job is NOT_EXECUTED, not simulated. The deterministic matrix remains the
  blocking CI.

### Remote CI jobs (run 45567709720, `363544b`)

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

| Capability | Value | Basis |
|---|---|---|
| `LTE_MULTI_UE_CONTEXT_ISOLATION_READY` | true at 256 | per-UE process/registry/DRB/TUN/IP |
| `LTE_MULTI_UE_S1AP_READY` | true | 256 contexts on one SCTP association |
| `LTE_MULTI_UE_NAS_SECURITY_READY` | true | per-UE AKA/NAS security |
| `LTE_MULTI_UE_BEARER_ISOLATION_READY` | true | per-UE EBI/E-RAB/TEID |
| `LTE_MULTI_UE_DRB_ISOLATION_READY` | true | 256 DRB/PDCP/RLC entities |
| `LTE_MULTI_UE_TEID_ISOLATION_READY` | true | allocator + per-bearer map |
| `LTE_MULTI_UE_UU_TRANSPORT_READY` | true (loopback) | association/source-port routing |
| `LTE_MULTI_UE_TUN_ISOLATION_READY` | partial | policy routing in one namespace |
| `LTE_MULTI_UE_FAILURE_ISOLATION_READY` | partial | survivor proven; reattach stale path |
| `LTE_64_UE_SCALE_ACCEPTED` | true | 64 online + probes |
| `LTE_128_UE_SCALE_ACCEPTED` | true | 128 online + probes |
| `LTE_256_UE_SCALE_ACCEPTED` | true | 256 online + probes |
| `LTE_512_UE_SCALE_ACCEPTED` | false / BLOCKED | host resource limit |
| `LTE_512_UE_BIDIRECTIONAL_SMOKE_ACCEPTED` | false | not executed |
| `LTE_SINGLE_UE_1GBPS_ACCEPTED` | false | D11, not attempted |

## 14. Unfinished

1. 512 UEs on a host with enough memory; 512 data-plane smoke and 10-minute
   retention; 60-second concurrent 8/16/32/64 traffic.
2. Same-eNB reattach after an abnormal exit through the bridge/MME stale path.
3. GUTI Reallocation (EMM type 97) is still ignored.
4. Per-UE namespaces/VRFs for hostile-tenant TUN isolation; the eNB Uu is
   loopback-only.
5. 256-UE production Detach and batch failure injection.
6. Live ECM-IDLE/Service Request (inherited from the real-EPC work).
7. UDP receive-queue drops on the isolated eNB/SGW-U were not profiled at 256;
   the per-UE data probes all passed.

## 15. Next phase

the multi-UE programme can continue on a larger host for the 512 gates and the failure/Detach
matrix. D11 (single-UE 1 Gbps) remains out of scope. The performance roadmap is
not advanced by this integration.

## the multi-UE programme gates

| Gate | Status | Evidence |
|---|---|---|
| the multi-UE programme-G1 exact baseline | PASS | `3ac2b88` |
| the multi-UE programme-G2 the real-EPC work audit | PASS | audit record |
| the multi-UE programme-G3 exact-SHA single UE regression | PASS | isolated EPC single/2-UE production path |
| the multi-UE programme-G4 multi-UE architecture audit | PASS | baseline audit |
| the multi-UE programme-G5 UE context isolation | PASS at 256 | per-UE logs/registry |
| the multi-UE programme-G6 UE registry | PASS | 256 S1AP contexts |
| the multi-UE programme-G7 multi-UE S1AP | PASS | 256 |
| the multi-UE programme-G8 SCTP stream management | PASS | 10 streams, 256 IDs |
| the multi-UE programme-G9 NAS security isolation | PASS | per-UE AKA/NAS |
| the multi-UE programme-G10 GUTI Reallocation | PARTIAL | type 97 ignored |
| the multi-UE programme-G11 bearer isolation | PASS | per-UE EBI/TEID |
| the multi-UE programme-G12 DRB/PDCP isolation | PASS | 256 |
| the multi-UE programme-G13 RLC AM multi-UE | PASS | 256, probes |
| the multi-UE programme-G14 multi-UE Uu transport | PASS | association routing |
| the multi-UE programme-G15 multi-UE TUN/IP | PARTIAL | one namespace/policy routing |
| the multi-UE programme-G16 multi-UE backpressure | PASS | the user-plane reliability work per-UE 64/16 retained |
| the multi-UE programme-G17 isolated Open5GS EPC | PASS | `d10epc`, own DB/pool/subscribers |
| the multi-UE programme-G18 512 test subscribers | PASS | 512 generated, 256 used |
| the multi-UE programme-G19 multi-UE harness | PASS | `tools/lte-multi-ue-scale.py` |
| the multi-UE programme-G20 1-64 UE scale | PASS | stages |
| the multi-UE programme-G21 128 UE scale | PASS | 128 |
| the multi-UE programme-G22 256 UE scale | PASS | 256 |
| the multi-UE programme-G23 512 UE attach | BLOCKED_RESOURCE_LIMIT | 5120 MB > 2926 MB |
| the multi-UE programme-G24 512 default bearers | BLOCKED | not started |
| the multi-UE programme-G25 512 DRB ready | BLOCKED | not started |
| the multi-UE programme-G26 512 unique IP | BLOCKED | not started |
| the multi-UE programme-G27 512 data plane smoke | BLOCKED | not started |
| the multi-UE programme-G28 512 10-minute stability | BLOCKED | not started |
| the multi-UE programme-G29 concurrent traffic | PARTIAL | per-UE smoke; no 60 s concurrent |
| the multi-UE programme-G30 single UE failure isolation | PASS | survivor 10/10 |
| the multi-UE programme-G31 same-eNB reattach | PARTIAL | bridge/MME stale path |
| the multi-UE programme-G32 batch Detach/cleanup | PARTIAL | isolated env cleanup; no 256 Detach |
| the multi-UE programme-G33 resource bound | PASS | measured block, no OOM |
| the multi-UE programme-G34 the ECM-IDLE work-the real-EPC work regression | PASS | 1020/1020, the TUN end-to-end work 79/79 |
| the multi-UE programme-G35 GCC/Clang/Sanitizer/Coverage | PASS | exact-SHA CI run `45567709720`: gcc, clang, ASan+UBSan, Coverage all success |
| the multi-UE programme-G36 GitHub CI | PASS | run `45567709720` on `363544b`: 8/8 jobs success; the live 256 EPC job is NOT_EXECUTED (no hosted EPC) |
| the multi-UE programme-G37 AGENTS/docs | PASS | multi-UE/scale records |
| the multi-UE programme-G38 capability governance | PASS | table above |
| the multi-UE programme-G39 final report | PASS | this document |

## Test baseline

- GCC Release serial `ctest`: **1020/1020 passed**, 0 failed.
- the TUN end-to-end work privileged three-process acceptance: **79/79**.
- Parent CI `3ac2b88`: 8/8.
- the multi-UE programme head `363544b`: exact-SHA CI run `45567709720` 8/8 success.

## Reproduce

The isolated EPC, 512 generated subscribers, address plan and the
`tools/lte-multi-ue-scale.py` procedure are in
`docs/performance/lte-512-ue-scale-testing.md`; the architecture and limits are in
`docs/architecture/lte-multi-ue-architecture.md`. The shared EPC is never used for the scale
run. The 512 target requires a host where the per-UE footprint plus the reserve
fits; this host stops at 256 by design.
