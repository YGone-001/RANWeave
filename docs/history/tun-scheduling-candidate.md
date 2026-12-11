# UE TUN scheduling candidate

Backpressure-aware UE TUN service scheduling and controlled A/B validation.
Baseline `4f97124` (CI #99, 9/9). Implementation plus isolated validation. No
production change was retained because the runtime gate could not be met; the
implementation, tests and patch are preserved locally.

```text
REPOSITORY_BASELINE_VERIFIED      ACCEPTED
HOST_STABILITY_GATE               PARTIALLY_ACCEPTED (30 s gate passed, then transitions)
HOST_CO_TENANCY_COMPARABILITY     BLOCKED_HOST_CO_TENANCY (1 valid pair of 3)
TUN_QUEUE_DELAY_DIRECT_MEASUREMENT NOT_ESTABLISHED (inference retained)
BACKPRESSURE_ADMISSION_SAFETY     ACCEPTED (exact admission, zero overshoot, tested)
TUN_SCHEDULING_IMPLEMENTATION     ACCEPTED_AS_CANDIDATE (built, tested, reverted)
TUN_BUDGET_UTILIZATION            NOT_MEASURED (no sustained-regime valid run)
UL4_GOODPUT_IMPROVEMENT           NOT_ESTABLISHED (+3.3 % in the one valid pair)
EQUAL_LOAD_LATENCY_IMPROVEMENT    NOT_MEASURED (not triggered)
UL1_REGRESSION                    NOT_MEASURED (not triggered)
DL4_REGRESSION                    NOT_MEASURED (not triggered)
RLC_AM_CORRECTNESS                ACCEPTED
PDCP_SECURITY_INTEGRITY           ACCEPTED
DRB_LIFECYCLE_INTEGRITY           ACCEPTED
CONTROL_PLANE_RESPONSIVENESS      ACCEPTED
MULTI_UE_REGRESSION               ACCEPTED (deterministic scalability suites; no retained change)
FULL_512_UE_REVALIDATION          NOT_MEASURED (no production change retained)
SHARED_EPC_INTEGRITY              PASS
PERF_P1_SUSTAINED_STATUS          NOT_MEASURED (historical 60 s remains below target)
EXACT_SHA_CI                      ACCEPTED (run 46568192306, #100, 9/9 on a7c1930)
ENGINEERING_ACCEPTANCE            PARTIALLY_ACCEPTED (doc commit a7c1930 pushed, CI #100 9/9 green)
```

## 1. Baseline

| Item | Value |
|---|---|
| HEAD / `origin/develop` at start | `4f971247ed6534e985aaf312e60f14538e0cd77b`, clean |
| Final HEAD / `origin/develop` | `a7c19308d377f1832faec1776502704c0f16c9bf` (documentation commit, pushed) |
| CI run 46555869878 | `Test` #99 on `4f97124`, success, 9/9 |
| CI run 46568192306 | `Test` #100 on `a7c1930`, **success, 9/9 jobs** (public API, exact SHA) |
| `build/lte-enb` / `build/lte-ue` | `4fa57481…` / `6ab9ec94…` (both unchanged at the end) |

## 2. Source audit (verified at the HEAD)

`src/lte/ue/app.cpp`: the main loop calls `UuNasTransport::Pump(timeout)` at the
top of the turn (`timeout = uuBusy ? 1 : 10` ms; the transport waits only on the
first receive, then drains up to 63 more without sleeping), then advances RLC
deadlines on elapsed milliseconds, then reads the TUN **at most 16 packets**.
The 64/16 watermark is evaluated once per turn, before the batch.

`DrbRuntime::SubmitIp` → `DrbBearer::SubmitIp` → PDCP `Protect` → `Rlc().SubmitSdu`.
`MaxDrbSduBytes` is 1600 and `maxPduBytes` is 1700 with a 2-octet header, so an
accepted SDU (≤1600) plus PDCP (2) is below the 1698-byte payload capacity:
**one IP packet is exactly one RLC PDU**, verified by a compile-time assertion.
`MaxOutstandingPdus()` is the largest per-bearer AM transmit-window occupancy.

## 3. Candidate implementation (reverted after the blocked gate)

1. `TunDevice::readable()` — non-blocking `poll(fd, 0)`.
2. Readiness-aware pump: when the TUN is readable and the UE is not already
   backpressured, the pump uses 0 ms instead of the 1 ms busy wait; the 1/10 ms
   policy and the drain and idle-backoff work idle backoff are otherwise untouched.
3. TUN budget 64 per turn.
4. **Exact intra-batch admission:** `outstanding + 1 <= 64` is checked before
   every read, so the batch never crosses the watermark, the overshoot is zero,
   no read packet is dropped for admission, and the 64/16 hysteresis is
   unchanged.
5. Nothing else changed: RLC window 512, timers, PDCP, TFT selection, ordering.

Prepared patch and test sources: `docs/history/evidence/tun-scheduling-candidate/candidate/`.

## 4. Deterministic validation

New tests (run before the candidate was reverted):

- `lte/tun/scheduling:*` — 5 cases, 79 assertions: accepted constants, the
  one-SDU-one-PDU invariant, admission exact at 0–64, bounded batch never
  passing the watermark, and the turn bound.
- `lte/drb/scheduling:*` — 1 case, 201 assertions against a real `DrbRuntime`
  over real Uu sockets: 64 submissions raise `MaxOutstandingPdus` by exactly one
  each and reach the watermark, admission then refuses, and after the peer
  acknowledges admission reopens.

Post-revert suite: **1031/1031 passed** (41.7 s), including the existing
DRB/RLC/PDCP/lifecycle/scalability suites.

Coverage against the work order's 20 cases: budget/admission/order/bounded-turn
(2,3,4,5,7,8) are covered by the new tests; failure counting, control-plane
responsiveness, deadline servicing, shutdown, released access, TFT/fallback,
RLC wrap/reorder/retransmission, PDCP security, idle wakeup and legacy paths
(1,6,9–20) are covered by the existing suites named above; case 6 (resume at the
low watermark) is exercised by the runtime test's post-ACK reopen and the
unchanged production hysteresis.

## 5. Host gate and A/B

**Preflight (30 s):** 6 vCPU, kernel 6.17.0-35, CPU PSI 0.00, memory PSI 0.00,
I/O PSI 0.07, MemAvailable 4.20 GB, SwapFree 1.70 GB, load 0.86, foreign CPU
16.5 % (qoderclicn) + 2.6 % (node), shared EPC six NFs unchanged.

**First campaign (idle-host gate, foreign < 12 %):** six attempts, all refused
(`BLOCKED` at 14.0–39.3 % foreign CPU). No run was executed.

**Second campaign (pairwise-comparability gate, declared in the plan before the
runs):** a pair is valid when the foreign CPU before/after each arm stays within
10 points of its own pre value and of its partner, PSI < 5, no new agent.

| Pair | Arm A (baseline) | Arm B (candidate) | Foreign pre/post | Valid | Δ |
|---|---:|---:|---|---|---:|
| 1 A→B | 98.50 | 101.78 | A 14.0/16.0, B 20.0/17.3 | **yes** | **+3.3 %** |
| 2 B→A | 99.44 | 101.98 | B 13.7/34.7 (transition), A 14.0/16.7 | no | — |
| 3 A→B | 98.66 | 102.62 | A 43.7/37.0, B 57.7/48.0 (diff > 10) | no | — |

Every arm ran at ~99–103 Mbit/s, i.e. in the co-tenancy regime, not the
150 Mbit/s quiet ceiling: the host carried 14–58 % of a core of foreign work
throughout, and the UE thread is exactly the resource that load competes for.
The one valid pair shows +3.3 %, below the 10 % gate and inside the pair's own
spread, so the candidate does not meet the primary gate. The equal-load latency
control and the UL1/DL4 regressions are conditional on a demonstrated primary
gain and were not triggered.

All invalidated runs and their foreign-CPU samples are retained under
`docs/history/evidence/tun-scheduling-candidate/pair{1,2,3}/`; no foreign process was touched and no
run was discarded.

## 6. Protocol and resource safety

- No RLC FAILED state, no NACK/out-of-window regression signal from the valid
  pair; the candidate's own runtime test drives the real AM entity to the
  watermark and back.
- PDCP COUNT/security, bearer selection, ordering and the 64/16 window are
  untouched by the candidate and covered by the unchanged suites.
- Memory stayed above 3.9 GB available; the 512 MiB floor was never approached.
- Idle behavior: `readable()` is only evaluated for a non-null, non-congested
  TUN; an idle UE keeps the 10 ms wait, so no busy polling was introduced.

## 7. Multi-UE and 512-UE

No production change was retained, so there is no scale risk to revalidate. The
deterministic scheduling/fairness/downlink suites passed in the full run; the
historical `LTE_512_UE_SCALE_ACCEPTED` result stands unchanged and no 512-UE or
8–16 UE live campaign was run (host co-tenancy; unnecessary without a retained
change).

## 8. Cleanup and shared EPC integrity

`idue`/`idepc`, their veths and `idtun` were removed; `d10ue`, `d10h0/d10h1`
and their eight rules are intact. No simulator, iperf3 or tcpdump process
remains. Shared EPC fingerprint: same six NF PIDs and hashes, same socket
inodes and zero drops, OCS balance and gap unchanged; only the RANWeave HEAD
moved. No shared subscriber, balance, sysctl, qdisc, affinity or scheduler
setting was written; `rmem_max/default` remain 212,992.

## 9. Remaining bottleneck

The quiet-regime plateau is still the UE TUN service cadence (16 packets per
~1.2 ms turn). It is not yet proven that removing it lifts throughput, because
the candidate could only be measured in a host regime where the UE thread is
CPU-limited, and there it makes no difference. The next step is a quiet-host
repetition of exactly this candidate (patch retained), with the same pairwise
gate, before any production retention.

## 10. Delivery

`docs/history/tun-scheduling-candidate-plan.md`, this report, and
`docs/history/evidence/tun-scheduling-candidate/` (candidate patch and tests, host gate, all
A/B arms with foreign-CPU samples, iperf JSON, samplers, capture-drop counts).
Documentation: `AGENTS.md` gains the admission-safety, comparable-host,
forensics-overhead, lag-vs-residence and ACK-vs-STATUS rules;
`docs/performance/lte-single-ue-1gbps-benchmark.md` §19 records the candidate, the blocked
A/B and the preserved 662.9 / 947.24 / ~150 Mbit/s distinctions. Commit
`a7c19308d377f1832faec1776502704c0f16c9bf` (documentation only) was pushed by the
owner; `origin/develop` matches, and workflow `Test` run **46568192306** (#100)
completed **success** on that exact SHA at 2026-12-01T03:29Z with all nine jobs
green (gcc, clang, ASan+UBSan, Coverage, Harness resource/memory, Privileged LTE
Mobility TUN, Production DRB GTP-U, Production UE DRB TUN end-to-end,
Production UE EPS lifecycle), re-verified through the public API.

## 11. Engineering conclusion

The implementation is complete, bounded and deterministic-tested; the runtime
acceptance is **blocked by host co-tenancy**, not by a measured regression. No
change was retained (the single valid pair improved by 3.3 %, below the gate),
and the branch carries only documentation. `ENGINEERING_ACCEPTANCE =
PARTIALLY_ACCEPTED`: engineering work accepted, performance gate not established,
one evidence-backed next action (quiet-host repetition of the retained patch).
