# Production UE user-plane reliability, backpressure and single-UE performance stabilization

- Branch: `develop`
- Baseline commit: `81e34a3` (`feat: carry production ue tun traffic over drb and a deterministic sgw`)
- Final commit: `8b54dfe` (`fix: keep the production ue user plane active under sustained load`)
- Exact-SHA CI: run [45542203055](https://github.com/YGone-001/RANWeave/actions/runs/45542203055), all 8 jobs success (2026-11-25)
- Date: 2026-11-25
- Design records: `docs/user-plane/lte-user-plane-stability.md` (new), `docs/user-plane/lte-production-ue-tun-user-plane.md` (the TUN end-to-end work baseline), `docs/history/lte-user-plane-baseline-performance.md`

## Executive summary

The TUN end-to-end work first-interval-then-zero UL stall was reproduced on the production
three-process path and attributed. The first boundary was the eNB Uu UDP receive
queue (947 dropped datagrams in the baseline), but removing that loss did not
restore the flow: the AM entities still ended in `FAILED`. The actual root cause
was that the LTE RLC AM timers are counted in one-millisecond ticks while the UE
application ticked the entities on every main-loop iteration — more than a
million times per second. A 15-tick `t-PollRetransmit` expired in microseconds,
the oldest unacknowledged PDU was retransmitted until `maxRetxThreshold` failed
the entity, and both directions stopped. Two RRC bugs compounded it: the UE
completed the connection only on an exact VT(A) value (later SRB1 PDUs pushed
VT(A) past it, so the UE stayed pending and refused the DRB reconfiguration),
and a reconfiguration arriving in the same batch was refused rather than held.
The DRB RLC also asked for a poll on almost every PDU because a kB enumerator
was used as a byte count.

After the fixes, three independent 30 s UL runs carried 241/249/251 MB at
67.4/69.6/70.1 Mbit/s (receiver 65.7/68.8/68.9) and a 60 s run carried 445 MB at
62.2 Mbit/s; three 30 s DL runs carried 200/187/183 MB at 55.9/52.3/51.1 Mbit/s
and a 60 s run 375 MB at 52.4 Mbit/s. Every run ended with the DRB RLC **ACTIVE**
(`state=0`), zero application drops, and the TUN backpressure pause/release
loop in operation (24-84 pauses per UL run). A simultaneous UL+DL run completed
with UL 58.5 Mbit/s and DL 6.5 Mbit/s; the DL portion is starved by the shared
path and is not claimed as an independent DL rate. This is not a 1 Gbps result
and not a live EPC result. The exact pushed SHA `8b54dfe` passed all 8 jobs of
GitHub run `45542203055`, including the blocking privileged three-process
user-plane job that now requires `rlc_state == 0`.

Failure injection was executed for three resources. Killing the Uu peer fails
the DRB RLC bounded and the UE still shuts down cleanly; deleting the UE TUN
makes the next read fail with `EBADFD` and the process exits through its failure
path; an SGW-U exit is invisible to the UE and the eNB keeps accepting uplink
GTP-U. No RRC re-establishment or DRB recovery follows an AM failure, and bearer
restoration failure injection was not executed. Those are reported as PARTIAL
and NOT_EXECUTED below, not as passes.

## Gate status

| Gate | Status | Evidence |
|---|---|---|
| G1 exact Git baseline | PASS | `81e34a3`; clean tree at start; all changes on `develop` |
| G2 the TUN end-to-end work evidence audit | PASS | `docs/history/lte-user-plane-baseline-performance.md` |
| G3 UL stall reproduction | PASS | iperf first interval ~75.4 Mbit/s then 0; AM `FAILED`; eNB Uu socket 947 drops |
| G4 DL failure reproduction | PARTIAL | the TUN end-to-end work's DL iperf3 never established; the user-plane reliability work did not separately reproduce the pre-fix DL stall before fixing the shared AM/SRB causes |
| G5 UL root cause | PASS | AM tick cadence, SRB completion, early reconfiguration, poll config, drain depth, TUN backpressure |
| G6 DL root cause | PARTIAL | DL shares the AM/SRB/poll causes and the fixed DL now runs 3x30 s + 60 s, but the pre-fix DL failure was not isolated in its own reproduction |
| G7 DRB app drop classification | PASS | 0 application drops in all stable runs; 4 malformed TUN reads per run are non-IPv4 kernel traffic; no inactive-bearer drops; Uu send failures 0 |
| G8 packet/byte accounting | PASS | UE TUN -> DRB -> eNB radio/S1-U -> SGW -> Core TUN counted per stage (table below) |
| G9 queue occupancy | PASS | `/proc/net/udp` drops and queue states sampled every second; 208 KiB default buffers; drops quoted per socket |
| G10 queue capacity/memory bound | PASS | drains bounded (64 Uu, 64 UE pump, 32 GTP-U); AM window 512; TUN in-flight 64; RSS 8.5/8.3/4.5 MiB |
| G11 TUN backpressure | PASS | 64/16 pause/resume; 24-84 pauses per UL run; no busy spin |
| G12 PDCP backpressure | PASS | PDCP is synchronous and has no queue; a packet either enters the RLC window or is refused before PDCP; the RLC window is the bound |
| G13 RLC AM backpressure | PASS | in-flight bounded at the application, window unchanged at 512, stable 30/60 s runs |
| G14 Uu socket backpressure | PASS | 64-frame bounded drains; eNB Uu drops 0-21 in UL runs, 0 in DL runs; UE Uu drops 0 |
| G15 GTP-U backpressure | PARTIAL | non-blocking S1-U send and `send-drops` accounting; SGW GTP-U receive still drops 1,062-1,643 UL datagrams per UL run and is classified, not hidden; no buffer enlargement |
| G16 event loop/timer stability | PASS | RLC ticks are elapsed-millisecond based with 20-tick catch-up; 60 s runs stay ACTIVE; paused turns are thousands, not tens of millions |
| G17 UL iperf3 3x30 s | PASS | 67.4 / 69.6 / 70.1 Mbit/s sender; 65.7 / 68.8 / 68.9 receiver; per-second curves in the run logs |
| G18 DL iperf3 3x30 s | PASS | 55.9 / 52.3 / 51.1 Mbit/s sender; 54.0 / 52.1 / 50.8 receiver |
| G19 bidirectional | PASS | UL 58.5 Mbit/s and DL 6.5 Mbit/s simultaneously; both complete; DL starvation documented |
| G20 60 s UL/DL | PASS | UL 62.2 Mbit/s / DL 52.4 Mbit/s, both ACTIVE |
| G21 Uu peer exit | PASS (bounded) / PARTIAL (recovery) | RLC FAILED bounded, clean SIGTERM shutdown; no bearer recovery |
| G22 SGW-U peer exit | PARTIAL | not detectable at the UE; eNB continues; no core-exit signal exists |
| G23 UE/Core TUN failure | PASS (UE TUN) / NOT_EXECUTED (Core TUN) | UE TUN deletion -> `EBADFD` -> bounded process exit; Core TUN deletion not executed |
| G24 bearer restoration failure injection | NOT_EXECUTED | no injection of a restoration failure was run |
| G25 resource cleanup | PASS (normal) / PARTIAL (failure) | normal shutdown and the TUN end-to-end work release/restoration clean; failure paths exit without recovery |
| G26 ECM-IDLE/Service Request regression | PASS | the TUN end-to-end work privileged acceptance exercises release, Service Request and restoration (78/78) |
| G27 the SRB1 attach work/the detach work/the ECM-IDLE work/the default-bearer work/the TUN end-to-end work regression | PASS | focused SRB/RLC/DRB/Uu suite 37/37; the TUN end-to-end work privileged 78/78 |
| G28 LTE/NR full regression | PASS | `ctest` 1020/1020, 0 failed (serial, GCC Release) |
| G29 GCC/Clang/Sanitizer/Coverage | PASS | exact-SHA CI: Build and test (gcc), Build and test (clang), Test (ASan + UBSan) and Coverage all success |
| G30 GitHub stability CI | PASS | `Production UE DRB TUN End-to-End User Plane (multi-process, blocking)` and `Production DRB GTP-U User Plane (deterministic, blocking)` both success on `8b54dfe`; the privileged case now asserts `rlc_state == 0` |
| G31 AGENTS.md / docs | PASS | `docs/user-plane/lte-user-plane-stability.md`, AGENTS the user-plane reliability work section, the TUN end-to-end work record pointer |
| G32 capability governance | PASS (documented) | capability table below; the live-handover capability enum was left unchanged because its contract counts exactly the missing live prerequisites |
| G33 exact-SHA GitHub CI | PASS | run `45542203055` on `8b54dfe`; 8/8 jobs success |
| G34 final report | PASS | this document |

## Reproduced baseline

From `docs/history/lte-user-plane-baseline-performance.md`:

- iperf3 0-1 s: 7.88 MB / 66.0 Mbit/s (a later run 75.4 Mbit/s); 1-2 s: 0 B; the
  client then stalled.
- eNB Uu socket `/proc/net/udp` drops: **947**; UE Uu drops 0.
- UE DRB RLC: tx 5899, retx 1117, out-of-window 19; eNB RLC tx 2632, retx 27,
  out-of-window 197.
- TCP sender: cwnd 1, unacked 275, notsent 1,437,864.
- With application backpressure the Uu drops became 0 but the entities still
  ended `FAILED`; the per-second trace then showed `failed-sn` and `poll-s/r`
  counts that identified the tick-cadence failure.

## Root causes and fixes

1. **AM timers ticked per loop instead of per millisecond.** The entity's
   `pollTicks`/`reorderingTicks`/`prohibitTicks` are milliseconds; the UE called
   `uuDrbs->Tick()` on every turn. Fix: `src/lte/ue/app.cpp` pumps the Uu socket
   with a 1 ms wait and ticks the SRB/DRB on elapsed milliseconds with at most
   20 catch-up ticks; `EnbMultiplexer::pollUu` does the same for the DRBs.
2. **RRC completion required `VtA == expectedAck_`.** Later SRB1 uplink PDUs can
   push VT(A) past the SetupComplete SN. Fix: complete when VT(A) has passed the
   SetupComplete SN inside the AM window (`rrc_srb1_runtime.cpp`).
3. **Early DRB reconfiguration refused.** A reconfiguration arriving in
   `RRC_CONNECTION_COMPLETE_PENDING` is now held and delivered by `Tick` after
   the transition; the application's TUN deferral remains.
4. **Poll on almost every PDU.** The DRB used a finite `pollByte` enumerator
   whose table value is a kB number used as bytes. Fix: DRB `t-PollRetransmit
   ms40`, `pollPDU p32`, `pollByte kBinfinity`, `maxRetxThreshold t32`,
   `t-Reordering ms5`, `t-StatusProhibit ms5`; the AM window stays 512.
5. **Shallow drains.** eNB Uu 16 -> 64 frames/poll; UE Uu pump 64; SGW 1 -> 32
   GTP-U datagrams/loop; the eNB peer uses the production `poll(16, 16)`.
6. **No application backpressure.** The UE pauses its TUN reader at 64
   unacknowledged PDUs and resumes at 16, and waits on the Uu socket while
   paused instead of spinning.
7. **Silent transport refusals.** Uu RLC send failures and S1-U `TrySend`
   refusals are counted (`send-failures`, `send-drops`), not discarded silently.

The `PollByteCount` unit inconsistency itself was not changed: the DRB and SRB
both use kBinfinity, and a later finite-pollByte use must fix the table and its
historical unit test together.

## Changes

- `src/lte/rrc-runtime/lte_am.{hpp,cpp}` — STATUS/poll counters, typed failure SN.
- `src/lte/rrc-runtime/lte_am_bearer.{hpp,cpp}`, `drb_runtime.{hpp,cpp}` — counter
  accessors, Uu send-failure accounting; outstanding-PDU query.
- `src/lte/rrc-runtime/rrc_srb1_runtime.{hpp,cpp}` — completion condition and
  held reconfiguration.
- `src/lte/rrc-runtime/rrc_drb_config.cpp` — DRB RLC timers/polls/maxRetx.
- `src/lte/rrc-runtime/uu_transport.cpp` — the pump drain is unchanged in the
  library; the UE's `UuNasTransport::Pump` drains 64.
- `src/lte/ue/app.cpp` — 1 ms Uu wait, elapsed-time RLC ticks, TUN 64/16
  backpressure, per-second `RANWEAVE_DRB_TRACE` and SRB trace, send-failure log.
- `src/lte/ue/uu_transport.{hpp,cpp}` — 64-frame pump and runtime accessor.
- `src/lte/enb/multiplexer.{hpp,cpp}` — 64-frame Uu drain, elapsed-time DRB
  ticks, appended `send-drops`/`send-failures` fields.
- `src/lte/enb/s1u_endpoint.cpp`, `ue_registry.hpp` — counted S1-U send refusals.
- `tools/lte-uu-sgw-peer.cpp` — 32-datagram GTP-U drain.
- `tools/lte-uu-user-plane-peer.cpp` — production poll budget and DRB trace.
- `test/lte/production_uu_user_plane.cpp` — `rlc_state == 0` assertion.
- `AGENTS.md`, `docs/user-plane/lte-user-plane-stability.md` — rules and record.

## Performance

Local, root, two network namespaces, real TUN and Core TUN, real Uu UDP and
GTP-U. Application goodput (iperf3 `-t 30/60 -i 1 --forceflush -f m`).

### UL

| Run | Transfer | Sender | Receiver | TCP retx | RLC tx/retx/oow | RLC state |
|---|---|---|---|---|---|---|
| ul1 | 241 MB | 67.4 Mbit/s | 65.7 Mbit/s | 1495 | 174880/153/1 | ACTIVE |
| ul2 | 249 MB | 69.6 Mbit/s | 68.8 Mbit/s | 1728 | 180472/149/1 | ACTIVE |
| ul3 | 251 MB | 70.1 Mbit/s | 68.9 Mbit/s | 1152 | 180926/146/1 | ACTIVE |
| ul60 | 445 MB | 62.2 Mbit/s | 61.7 Mbit/s | 2504 | 322918/319/5 | ACTIVE |
| extra 30 s | 186 MB | 52.0 Mbit/s | 51.1 Mbit/s | 662 | 133334/151/0 | ACTIVE |

### DL

| Run | Transfer | Sender | Receiver | TCP retx | RLC tx/retx/oow | RLC state |
|---|---|---|---|---|---|---|
| dl1 | 200 MB | 55.9 Mbit/s | 54.0 Mbit/s | 96 | 76887/94/1 | ACTIVE |
| dl2 | 187 MB | 52.3 Mbit/s | 52.1 Mbit/s | 110 | 72462/115/0 | ACTIVE |
| dl3 | 183 MB | 51.1 Mbit/s | 50.8 Mbit/s | 149 | 69813/88/0 | ACTIVE |
| dl60 | 375 MB | 52.4 Mbit/s | 52.3 Mbit/s | 227 | 142791/182/1 | ACTIVE |

### Bidirectional

| Flow | Transfer | Sender | Receiver |
|---|---|---|---|
| UL (shared) | 209 MB | 58.5 Mbit/s | 57.7 Mbit/s |
| DL (shared) | 23.2 MB | 6.50 Mbit/s | 6.36 Mbit/s |

The UL direction takes the shared capacity; the DL flow completed but is
starved. The result is a bidirectional stability observation, not two
independent rates.

### CPU and memory (30 s UL, 30.7 s sample window)

| Process | CPU | Peak RSS | VmHWM |
|---|---|---|---|
| `lte-ue` | 44.9% of one core | 8,516 KiB | 8,516 KiB |
| eNB peer | 45.8% of one core | 8,264 KiB | 8,264 KiB |
| SGW peer | 11.7% of one core | 4,532 KiB | 4,532 KiB |

CPU is `(utime+stime)/CLK_TCK`; RSS/VmHWM are from `/proc/<pid>/status`.

## Per-stage accounting (UL run ul1)

| Stage | Packets | Bytes |
|---|---|---|
| UE TUN reads / DRB submits | 174,727 | 262,059,575 |
| eNB radio uplink / S1-U uplink | 174,727 | 262,059,575 |
| SGW GTP-U received | 173,288 | (1,439 lost at the SGW socket) |
| SGW Core TUN writes | 173,288 | |
| SGW downlink GTP-U sent | 91,828 | |
| eNB S1-U downlink / radio downlink | 91,198 | 4,792,183 |
| UE DRB downlink / TUN writes | 91,198 | 4,792,183 |

Loss classification: the SGW's 1,439 missing UL datagrams equal its GTP-U
socket drop count exactly; the eNB's S1-U socket dropped 630 DL datagrams; the
eNB Uu socket dropped at most 6 UL frames; the UE Uu socket dropped 0. The
SGW's `unknown_teid_drops=1` is the first uplink overtaking the initial map
read, and its `tun_drops=3` are startup Core-TUN refusals. The UE's
`malformed=4` are non-IPv4 TUN reads (kernel IPv6/ND), not user data. Zero
application, PDCP, RLC-unknown, inactive-bearer or Uu-send drops.

Drop maxima across runs:

| Run | eNB Uu | UE Uu | eNB S1-U | SGW GTP-U |
|---|---|---|---|---|
| ul1 | 6 | 0 | 630 | 1439 |
| ul2 | 0 | 0 | 514 | 1643 |
| ul3 | 21 | 0 | 878 | 1062 |
| dl1 | 0 | 0 | 92 | 0 |
| dl2 | 0 | 0 | 99 | 0 |
| dl3 | 0 | 0 | 138 | 0 |

These are kernel UDP receive-queue drops at the default 208 KiB buffers; they
are classified and left in place. TCP recovers them (the retransmission counts
above). The SGW and eNB S1-U sockets are the remaining transport loss points.

## Failure injection

| Injection | Observation | Verdict |
|---|---|---|
| Kill Uu peer at 8 s | UE DRB RLC `FAILED` (`state=1`, failed after 64 outstanding, backpressure engaged); process alive; clean SIGTERM shutdown | Bounded PASS; no recovery (PARTIAL) |
| Kill SGW-U at 8 s | Not observable at the UE; eNB continues accepting UL GTP-U; RLC ACTIVE; clean SIGTERM shutdown | PARTIAL / NOT_DETECTABLE |
| Delete UE TUN at 8 s | Next read fails `EBADFD`; `ERROR: LTE TUN read failed: File descriptor in bad state`; process exits through the failure path (no statistics block) | Bounded PASS |
| Core TUN deletion | not executed | NOT_EXECUTED |
| Bearer restoration failure | not executed | NOT_EXECUTED |

## Capability governance

The live-handover `HandoverCapability` enum deliberately still counts exactly
the missing live prerequisites (its test asserts that set), so the user-plane reliability work
capabilities are governed here and in `docs/user-plane/lte-user-plane-stability.md` rather
than by widening that enum:

| Capability | Value | Basis |
|---|---|---|
| `LTE_DRB_FLOW_CONTROL_READY` | true | 64/16 TUN backpressure, 512 window, bounded drains, zero app drops |
| `LTE_SUSTAINED_UL_TRANSFER_READY` | true | 3x30 s and 60 s runs, all ACTIVE |
| `LTE_SUSTAINED_DL_TRANSFER_READY` | true | 3x30 s and 60 s runs, all ACTIVE |
| `LTE_BIDIRECTIONAL_SUSTAINED_TRANSFER_READY` | true | simultaneous 30 s UL+DL completed; DL starved by shared capacity |
| `LTE_UU_PEER_LOSS_BOUNDED_READY` | true | bounded RLC failure and clean shutdown |
| `LTE_SGW_PEER_LOSS_BOUNDED_READY` | false | no core-exit detection |
| `LTE_UE_TUN_LOSS_BOUNDED_READY` | true | bounded EBADFD exit |
| `LTE_FAILURE_RECOVERY_READY` | false | no RRC/DRB re-establishment |
| `LTE_OPEN5GS_ATTACH_ACCEPTED` | false | no live EPC run |
| `LTE_SINGLE_UE_1GBPS_ACCEPTED` | false | not attempted; 62-70 Mbit/s measured |
| `LTE_512_UE_SCALE_ACCEPTED` | false | separate campaign |

## Regression and CI

- `ctest` (GCC Release, serial): **1020/1020 passed**, 0 failed.
  Parallel `ctest -j` produces known port collisions between network tests; the
  serial run is the local oracle and CI runs its own matrix.
- Focused SRB/RLC/DRB/Uu suite: 37/37; RLC/SRB unit cases include the loss,
  corruption and out-of-window cases.
- the TUN end-to-end work privileged acceptance (three real OS processes, two namespaces, real TUNs,
  release, Service Request, restoration): **78/78 passed** with the new
  `rlc_state == 0` assertion.
- The five-job GitHub matrix (GCC, Clang, ASan+UBSan, Coverage, privileged
  LTE Mobility TUN) and the blocking production-UE user-plane jobs ran on the
  exact pushed SHA `8b54dfe` in run `45542203055`: **8/8 jobs success**
  (2026-11-25T03:45Z-03:53Z).

### Remote CI jobs (run 45542203055, `8b54dfe`)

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

## Remaining gaps

1. DL pre-fix failure was not reproduced in isolation (G4/G6 PARTIAL); the
   shared AM/SRB/poll causes are established and the DL now runs.
2. SGW-U and eNB S1-U sockets still drop under burst (G15 PARTIAL); the
   drops are counted and recoverable, not eliminated.
3. SGW-U exit is not detectable at the UE (G22 PARTIAL).
4. Core TUN failure and bearer-restoration failure injection were not executed
   (G23/G24).
5. No failure recovery follows an AM failure (G21/G25 PARTIAL).
6. Clang, ASan/UBSan and Coverage were not run locally; the exact-SHA CI
   (run `45542203055`) passed all four.
7. The `PollByteCount` kB/byte table is a known inconsistency; the user-plane reliability work
   configuration avoids it, and a future finite-pollByte change must fix the
   table and its unit test together.

## Reproduce

The deterministic the TUN end-to-end work privileged acceptance (the CI gate):

```bash
cmake -S . -B cmake-build-d7 -DCMAKE_BUILD_TYPE=Release
cmake --build cmake-build-d7 --target nr-tests lte-ue lte-uu-user-plane-peer \
  lte-uu-sgw-peer lte-uu-traffic-probe --parallel "$(nproc)"
sudo unshare --net --mount --pid --fork --mount-proc -- bash -c '
  ip link set lo up
  export RANWEAVE_RUN_PRIVILEGED_TUN_TESTS=1
  ./cmake-build-d7/nr-tests --no-skip \
    --test-case="lte/d7/acceptance: the production ue carries tun ip traffic over drb and gtpu end to end"'
```

The local stability harness used the production `lte-ue`, the production
`EnbMultiplexer` peer and the deterministic SGW peer in two `ip netns`
namespaces, a veth pair, real TUNs (`10.45.0.2` UE, `10.45.0.1` Core), iperf3
`-t 30/60 -i 1 --forceflush -f m`, and `RANWEAVE_DRB_TRACE=1` for the per-second
AM/SRB trace. `/proc/net/udp` was sampled every second in both namespaces; CPU
and RSS came from `/proc/<pid>/stat` and `/proc/<pid>/status`. The generated
logs, PCAPs and run directories are local artifacts and are not committed.
