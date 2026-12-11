# 512-UE activity-aware scheduling

Date: 2026-11-26
Starting SHA: `75bc80a2a3a5164ca19cb7853b215bed0d54c8ea`
Branch: `develop`. The production Uu/DRB tree starts at `363544b` plus the paced-concurrency work;
the activity-aware scheduling work adds the activity-aware RLC scheduler and its tests.
Host: 6 cores, 7.7 GiB, 4 GiB swap. All evidence is local and git-ignored under
`docs/history/evidence/512-ue-scheduling/`.

## 1. Final verdict

| Item | Result |
|---|---|
| Scheduler audit | PASS — `docs/history/lte-512-ue-rlc-scheduler-audit.md` |
| DRB activity scheduling | PASS — idle DRBs are not enqueued or scanned |
| SRB activity scheduling | PASS — idle SRB contexts are not enqueued |
| Timer deadline scheduling | PASS — existing poll/reordering/prohibit timers only |
| STATUS/ACK processing | PASS in the 8-UE live run; the 512-UE sustained run fails per-UE (below) |
| Backpressure | The user-plane reliability work 64-PDU pause is preserved; it resumes in the 8-UE run |
| Idle entity skip | PASS — unit tests + 8-UE live |
| All-active scheduling | PASS — 512-entity fairness/order unit tests |
| Scheduler fairness | PASS — deadline order and equal-deadline insertion order |
| 8 UE concurrent (512 fleet) | FAILED at 512 (UE 1/2/64 path); PASS in the 8-UE environment |
| 16 / 32 / 64 concurrent | FAILED at 512 (0 delivered) |
| Capacity sweep | EXECUTED — all offered rates delivered 0 at 512 (the same stalled UEs) |
| TCP 512 UE | FAILED — connect timeouts on the same stalled UEs |
| PCAP | PASS — five non-zero captures; 4/7 representative probes (128/256/384/512) |
| Failure recovery 8 UE | PASS — three rounds |
| 512 failure isolation / reattach | PASS — one 512-fleet kill/release/reattach |
| 512 full regression | PASS for attach/bearer/DRB/IP/smoke/stability |
| 600 s stability | PASS — 512 sessions |
| 512 Detach | PASS — sessions 0, processes 0 |
| Resource cleanup | PASS |
| `LTE_512_UE_SCALE_ACCEPTED` | **false** |

## 2. Git and CI

- Starting SHA `75bc80a`. the activity-aware scheduling work commits `7dcb831` (activity-aware scheduling
  and its tests) and `bd70b78` (AGENTS and the two design records); final SHA
  `bd70b78`.
- GitHub Actions run [45924015680](https://github.com/YGone-001/RANWeave/actions/runs/45924015680)
  completed **success** at the exact SHA
  `bd70b78545d2e50bb8191b42461066b4194db335` (created 2026-11-27T01:41:36Z,
  updated 2026-11-27T01:49:13Z). All 9 jobs passed:
  - Build and test (gcc), Build and test (clang), Test (ASan + UBSan),
    Coverage, Privileged LTE Mobility TUN Integration;
  - Production UE EPS lifecycle (two processes), Production DRB GTP-U User
    Plane (deterministic, blocking), Production UE DRB TUN End-to-End User
    Plane (multi-process, blocking);
  - Harness resource and memory model tests.
- C++ tests at the activity-aware scheduling work code: 1028 cases / 145,312 assertions, SUCCESS locally
  and in the CI matrix.

## 3. Scheduler audit and implementation

The first paced implementation call chain and the per-`OnTick` work are in the audit record. In short,
the eNB ran `OnTick` on 512 DRB runtimes and 512 SRB contexts per elapsed
millisecond; an idle entity's tick decrements zero timers. the activity-aware scheduling work adds:

- `LteAmEntity::NextTickIn()` — nearest running timer in 1 ms ticks, or
  `NeverTick`; `Tick(n)` advances the same protocol logic.
- activity callbacks from every SDU submit, received PDU and received STATUS;
- `LteAmBearer::AdvanceTo(now)` with a bounded 20-tick catch-up and an idle
  baseline so a long idle is never charged to new work;
- `lte::rlc::RlcTickScheduler`, a deadline multimap with id/sub-id,
  generation, version and deadline; stale entries are skipped before an
  entity is touched;
- the eNB DRB runtime scheduler (one entry per runtime with a finite bearer
  deadline) and the SRB runtime per-context scheduler;
- counters on both schedulers and a shutdown log line
  (`RLC scheduler statistics: drb-schedules=... drb-ticks=... srb-...`).

The deterministic SRB tests use `EnbSrb1Runtime::Tick(nowMs)` with a synthetic
1 ms-per-round clock; production `Tick()` passes the monotonic clock, and the
activity callback uses the most recent Tick clock, so the two cannot disagree.

The first paced implementation at 512 UEs: about 1,024,000 full entity ticks/s regardless of activity. the activity-aware scheduling work
at 512 UEs: only the active entities hold deadlines; the idle 504 DRB and the
idle SRB contexts are absent from the queue. The test suite proves the
skip/fairness/lifetime behaviour; the 8-UE live run proves the data path.

## 4. 512 UE concurrent result

The 512 UE fleet attached and retained correctly: 512 MME sessions, per-stage
probes 1024/1024 at the 512 stage, 600 s at 512 sessions, MemAvailable 3,564 MB,
SwapUsed 2,817 MB, and a 512 production Detach back to 0.

The paced 8/16/32/64 levels at 50 pps/UE delivered 0. The evidence identifies a
new, per-UE failure rather than the eNB-wide tick load:

- UE 1 log: `DRB uplink backpressure engaged at outstanding-pdus=64`,
  `backpressure-pauses=1 paused-turns=425770`, `DRB user-plane statistics:
  ul=196 dl=132`, `UE DRB RLC: tx=435 retx=239 out-of-window=38 state=1`. The
  UE's DRB RLC reached the FAILED state.
- eNB UE 1 statistics: `radio-ul=132 radio-dl=132 s1u-ul=132 s1u-dl=132`,
  inactive drops 0. The eNB received and forwarded 132 of the UE's 196 UL
  packets; the remaining 64 stayed outstanding.
- 128/256/384/512 single probes succeeded during the capture; UE 1/2/64 failed.
  The same UEs carried the harness stage probes earlier.
- The eNB's liveness log shows one isolated silent release (UE 300, the
  deliberate recovery victim) and zero mass-silence skips; the mass guard is
  intact. UE 1 was not released: its stall is RLC-level.

The eNB scheduler counters line was not captured at the eNB shutdown in this
run; the structural change is verified by the unit tests and the 8-UE live
result, not by a fabricated tick count.

Interpretation, stated without overreach: the all-context tick cost has been
removed and the 8-UE path passes, but at 512 online UE processes the sustained
8-active-UE path stalls in the per-UE DRB RLC window (the UE's RLC fails after
239 retransmissions and 38 out-of-window events while the eNB reports only 132
of 196 received). The remaining work is the per-UE RLC/queue and host
scheduling path under 512 processes, not the eNB-wide tick loop. `LTE_512_UE_SCALE_ACCEPTED`
stays false; no window, watermark or timeout was relaxed.

## 5. 8 UE regression (the activity-aware scheduling work)

- Attach 8/8, per-stage probes 0 loss.
- Paced 1/2/4/8 and 8x60 s at 50 pps/UE: 24,000/24,000, loss 0, duplicate 0,
  corrupt 0, UL/DL 4.39 Mbit/s.
- TCP 64 KB, 256 KB, 1 MB, 4 MB: COMPLETE with equal SHA-256.
- Three kill/release/reattach rounds: all ATTACHED, victim probe 0 loss,
  neighbours 0 loss; the first round detected the silent peer in 11.0 s.

## 6. TCP and PCAP at 512

TCP: all four sizes failed with connect timeouts on the stalled UEs; this is
the same per-UE stall, not a tool regression (the tool passed locally and in
the 8-UE run).

PCAP (new evidence directory; the earlier captures are retained):

| File | Bytes | Packets |
|---|---:|---:|
| s1-mme-s1u.pcap | non-zero | 46 |
| pdn-inner.pcap | non-zero | 40 |
| s1u-veth.pcap | non-zero | 46 |
| uu-loopback.pcap | non-zero | 9,443 |
| ue-tun.pcap | non-zero | 5 |

Representative probes: 128/256/384/512 PASS; 1/2/64 FAILED (the stalled UEs).
The capture is valid evidence; the probe results are recorded.

## 7. Resources and environment

- 512 UE memory: 3,564 MB MemAvailable, 2,817 MB SwapUsed, 3.0 MB/UE model,
  512 MB floor never approached; Swap/PSI gates unchanged.
- The shared laboratory EPC was not started, stopped or modified. During this
  phase its owner replaced the install tree; the isolated EPC was rebuilt to
  use the new `/usr/local/src/install` binaries and the same isolated configs
  and `xcloud_d10` subscribers. The shared EPC remained the owner's own state.

## 8. Limits and next step

- The 512 sustained concurrency gate remains. The next investigation is the
  per-UE DRB RLC under 512 online UE processes: the UE-side RLC TX/RX counters
  (retransmission, out-of-window, failure), the eNB's STATUS delivery to a
  specific UE, the UE app's Uu/TUN scheduling and the host CPU. The eNB-wide
  tick loop is no longer the candidate.
- GUTI Reallocation, live ECM-IDLE/Service Request, S1 handover and the single
  UE 1 Gbps target remain outside this phase.
- The Uu remains a simulated loopback envelope; no RF or live-EPC throughput is
  claimed.
