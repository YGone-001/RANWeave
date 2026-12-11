# 512-UE Uu drain and idle backoff

Date: 2026-11-27 (CI verified 2026-11-30)
Starting SHA: `bd70b78545d2e50bb8191b42461066b4194db335` (`develop`)
Host: 6 cores, 7.7 GiB RAM, 4 GiB swap. All scale work used the isolated
Open5GS EPC; the shared laboratory EPC was not started, stopped or modified.

## 1. Final verdict

| Item | Result |
|---|---|
| Overall | **PARTIAL** — every gate passes except the paced 8/16/32/64 lossless gate |
| Git baseline and the activity-aware scheduling work audit | PASS |
| Per-UE RLC/Uu instrumentation | PASS — `docs/protocols/lte-rlc-am-forensics.md` |
| UE/eNB event correlation | PASS — trace + `tools/lte-rlc-forensics.py` |
| STATUS/ACK analysis | PASS — `docs/history/lte-512-ue-status-ack-analysis.md` |
| TX/RX window analysis | PASS — no SN/ACK/window arithmetic inconsistency |
| Uu UDP and socket-drop audit | PASS — eNB socket drops 5,496; RcvbufErrors +5,487 |
| Linux scheduling audit | PASS — CPU PSI 99%, eNB 0.7% CPU / 43% runqueue wait |
| Timer lateness | PASS — UE `late-max-ms=298–696`; eNB deadline-late counters recorded |
| Failed-UE reproduction | PASS — all 8 active UEs failed, 0/24,000 |
| Successful comparison | PASS — same UEs 1–8 pass 8×60 s in the 8-UE environment |
| Root cause confirmation | PASS — mixed: 512-process CPU wakeup load → Uu socket loss → RLC FAILED |
| Minimal production fix | PASS — idle wait backoff, conditional Uu drain, NACK pacing, SNOW 3G tables |
| Unit tests | PASS — 1,031 cases / 145,474 assertions |
| 8-UE regression | PASS — TCP, paced 1/2/4/8, 8×60 s 24,000/24,000, 3 recovery rounds |
| 512 single-UE gates | PASS — 7/7, 3,000/3,000 each |
| 512 rotating active sets | PASS — 6/6, 24,000/24,000 each (144,000 total) |
| 8/16/32/64 active at 512 | **FAILED** — 8: 24,000/24,000; 16: 47,914/48,000; 32: 96,000/96,000; 64: 191,805/192,000 |
| Capacity sweep | NOT_EXECUTED — the lossless gate did not pass |
| TCP at 512 | PASS |
| PCAP | PASS |
| Failure recovery at 512 | PASS |
| 600 s stability | PASS — 512 sessions, 1024/1024 probes |
| 512 Detach | PASS — 512 to 0 |
| Resource cleanup | PASS |
| the ECM-IDLE work–the real-EPC work regression | PASS — full doctest suite |
| GCC/Clang/Sanitizer/Coverage | PASS — GitHub Actions “Test” #95 on the exact SHA |
| GitHub CI | PASS — 9/9 jobs on `79cd715` (run 46336852179) |
| `LTE_512_UE_SCALE_ACCEPTED` | **FALSE — PARTIAL** |

## 2. Git and CI

- Starting SHA `bd70b78`.
- the drain and idle-backoff work commits: `ef4b42f` (forensics and runtime fixes), `37c49b0` (SNOW 3G
  tables), `79cd715` (agent rules and records).
- Final SHA: `79cd715` on `develop` (pushed; `origin/develop` matches).
- GitHub Actions “Test” #95 (push, run
  [46336852179](https://github.com/YGone-001/RANWeave/actions/runs/46336852179))
  completed **success** on the exact SHA `79cd715`, 2026-11-30T01:54:53Z.
- All 9 jobs passed: Build and test (gcc), Build and test (clang), Test
  (ASan + UBSan), Coverage, Harness resource and memory model tests,
  Privileged LTE Mobility TUN Integration, Production DRB GTP-U User Plane
  (deterministic, blocking), Production UE DRB TUN End-to-End User Plane
  (multi-process, blocking), Production UE EPS lifecycle (two processes).
- Local Release suite after the final commit: 1031/1031.

## 3. Root cause

The failure is **not** an RLC SN/window arithmetic error. It is a mixed
host-runtime and transport failure:

1. Every one of the 512 production UE processes waited 1 ms on the Uu socket
   even when it had no RLC timer, no outstanding PDU and no traffic. At 512
   processes this is about 512,000 wakeups/s. CPU PSI `some avg10` was 99% in
   the reproduction; the eNB process obtained about 0.7% of one core and spent
   about 43% of the 77-second paced window in runqueue wait. The UE processes
   used about 1.3% of a core each, about 6.7 cores in aggregate on a 6-core
   host; `majflt` was 0, memory PSI was 0 and swap was flat, so this is CPU
   scheduling, not swap-in.
2. The eNB's shared Uu socket (`127.0.0.1:47100`, 212,992-byte receive buffer)
   held 193,152 bytes at the first paced sample and dropped 5,496 datagrams
   before draining. `Udp: RcvbufErrors` rose by 5,487; `softnet_stat` drop and
   squeeze did not move. The UE Uu sockets sampled (48001, 48002, 48008,
   48064) showed no drops.
3. The dropped frames carried UE STATUS/ACK PDUs (and at least one downlink
   PDU in UE 7's trace). The eNB's downlink RLC lost the ACK for its last
   unacknowledged SN, retransmitted 36–44 times and failed. The eNB's DRB RLC
   uses one ACTIVE/FAILED state for both directions, so `OnPdu` then stopped
   accepting uplink. The UE's TX window could not advance, the 64/16 backpressure
   paused at 63–72 outstanding PDUs and never resumed, and the UE reached
   `max-retx`.

The first hard failure differs by one or a few SNs per UE because the two
directions are independent: the eNB downlink TX failed first for UE 2/3/4/6/8,
and the UE uplink TX failed first for UE 1/5/7. Both are the same transport
loss and the same shared-state amplification.

The secondary application defect is that `EnbMultiplexer::poll()` did not count
a Uu-only turn as handled, so `DrainUserPlane` stopped after one 64-frame batch.
The deterministic `lte/enb-uu/uu-only` test showed `poll=false`,
`DrainUserPlane=0` and 65/129 frames drained before the fix; after it, the test
drains 129/129 and passes.

### Diagnostic 512 run before the UE activity-aware tick

The first 512 run applied the 10 ms idle Uu wait and the Uu drain accounting.
It passed the 512 attach/probes, all seven single-UE 60 s gates, all six
rotating 8-UE sets, the 8-UE lossless level, TCP, PCAP, recovery and Detach,
but the gate stopped at the paced levels:

```
level 8  sent=24000  received=24000  loss=0
level 16 sent=48000  received=47924  loss=76
level 32 sent=96000  received=12000  loss=84000
level 64 sent=192000 received=8997   loss=183003
```

The host sampler for that run measured CPU PSI up to 65% and the eNB Uu socket
dropped 52,716 frames (`RcvbufErrors` +53,872, queue 192,192 bytes). The idle
UEs still executed one RLC tick per elapsed millisecond even when the entity
had no timer or transmission: 512 processes × 1,000 ticks/s. The UE was still
a host-load source, not only its 1 ms Uu wait. The final fixes add
`UuNasTransport::AdvanceTo`/`UeSrb1Runtime::AdvanceTo` and
`DrbRuntime::AdvanceTo`, so an idle entity is not ticked and an active one is
advanced by elapsed milliseconds.

A second targeted 512 run with that change still lost at 16/32/64
(16: 33,466/48,000; 32: 12,000/96,000; 64: 6,000/192,000) and the eNB Uu socket
dropped 79,537 frames. The remaining burst is the RLC retransmission report:
one STATUS can name dozens of missing PDUs, and the sender retransmitted them
all at once into the 212,992-byte shared socket. The final pacing change
processes at most two NACK retransmissions per received STATUS; the peer's next
STATUS carries the rest. The windows, timers, `maxRetx` and the 64/16 backpressure are
unchanged.

### Final 512 run before the conditional Uu drain

The full acceptance with those three changes passed the 512 attach/probes, the
600 s stability window, all seven single-UE gates and all six rotating 8-UE
sets. It then passed paced level 8 (24,000/24,000) and failed at 16, 32 and 64:

```
level 16 sent=48000  received=38157  loss=9843   ul=8.543Mbps dl=6.980Mbps
level 32 sent=96000  received=22264  loss=73736  ul=5.586Mbps dl=4.073Mbps
level 64 sent=192000 received=13602  loss=178398 ul=0.494Mbps dl=2.488Mbps
```

The host sampler measured CPU PSI up to 48.5% during level 16 and the eNB Uu
socket dropped 160,806 datagrams, with the receive queue standing at
160–210 KB. The eNB used about 64% of a core and the 16 active UEs 3–7% each.
`strace` showed why the 496 idle UEs were still expensive: `UuNasTransport::Pump`
called 64 receives per turn unconditionally, so an idle UE did one 10 ms wait
and then 63 empty non-blocking receives. Two idle UEs measured 5,550 and
28,700 `poll` calls per second; at 512 processes that is millions of syscalls
per second and the remaining host-scale load. The drain now continues only
when the first receive delivered a frame (`UeSrb1Runtime::Pump` returns that
fact), so an idle turn is one wait. `EnbMultiplexer::pollUu` already stops on
an empty receive; the eNB side needed no further change.

### The AS cipher cost and the SNOW 3G tables

The second 512 run with the conditional drain still failed at 16/32/64
(16: 47,994/48,000 — 6 lost; 32: 34,535/96,000; 64: 27,024/192,000) and the
eNB Uu socket dropped 176,340 frames during level 32. Levels 8 and 16 had no
drops before the level-32 transition; the drops began with the larger active
set, not with idle UEs. The eNB used 86% of a core at level 16 and 94% at
level 32, so the transport was no longer the first bottleneck.

A one-time diagnostic of the Initial Context Setup Request shows the MME sends
`enc=0x4000 int=0x4000` — EEA1/EIA1 only, although the UE's Attach advertises
EEA0/EEA2 and EIA2. The eNB's ordered allowlist `{EEA2, EEA1, EEA0}` therefore
selects EEA1/EIA1, as the standard requires for the capabilities it received.
`perf` on the live eNB attributed **75.5% of its cycles to `MULxPOW`** in
`src/lib/crypt/snow3g.cpp`: the TS 33.401 `MULalpha`/`DIValpha` functions
evaluated `MULxPOW` recursively for every LFSR initialization clock, hundreds
of dependent GF multiplies per PDU.

The selection and allowlist are unchanged. The two functions now use
256-entry tables evaluated once; the keystream is identical, and the
TS 33.401 128-EEA1 reference vector still passes
(`lib/crypt/crypt: 128-NEA1 matches the TS 33.401 reference ciphertext`).
At the same 8-UE paced load the eNB CPU fell from 62% (the drain and idle-backoff work run 1) to 14%; the
8-UE regression passed TCP 64 KB–4 MB, paced 8×60 s lossless and three
recovery rounds. No RLC, PDCP, transport or memory parameter changed.

## 4. RLC AM

- The accepted SNs advanced in order; `tx_window_advance` matched each ACK_SN.
- Poll expiries retransmitted the oldest stored PDU with a poll; poll counts
  are consistent with the 40 ms timer.
- NACK processing retransmitted the named SNs; UE 3 processed 826 NACKs and UE
  5 processed 260, so the NACK path itself is not dropping them.
- Reordering expiry was 0 in the failure window; no hole was acknowledged past.
- UE 1's failure event: `tx=252 retx=57 vtA/vtS=131/195 vrR/vrH=131/131
  outstanding=64 status-s/r=44/91 failed-sn=131`.
- The eNB's failure event for UE 1: downlink `tx=169 retx=38 vtA/vtS=130/131
  status-s/r=95/43 failed-sn=130`.
- UEs 64/128/256/384/512 completed their five-packet stage probes with no
  missing SN; those probes are not a sustained 50 pps comparison.

## 5. Uu UDP

- eNB socket queue at the first paced sample: 193,152 bytes of 212,992.
- eNB socket drops: 2,158 → 5,496; all of the 5,496 were reached by 12:18:20,
  about 13 s into the paced run. The queue then drained to 0.
- `Udp: RcvbufErrors` increment: 5,487. `softnet_stat` drops/squeeze: 0/0.
- eNB Uu endpoint: `sent=50145 malformed=0 held=0 released=0
  pending-dropped=0 frames-received=899286 poll-batches=1361478`.
- The per-UE trace shows the missing STATUS/ACKs and the corresponding
  retransmission exhaustion; the loss is not one-directional.

## 6. Host scheduling

- Reproduction: CPU PSI 98.9–99.0%, memory/IO PSI 0; MemAvailable 3,144–3,230
  MB, SwapUsed 2,936 MB flat.
- eNB: 55 CPU ticks (0.55 s) over 77 s (≈0.7% of a core), 32.9 s runqueue wait
  (≈43%); RSS 15.5 MB.
- UE: ≈1.3% of a core each, ≈6.7 cores for 512; `majflt=0`; `RLC tick calls`
  ≈2.35M over the reproduction, ≈1,000/s per UE.
- The 10 ms wait reduces idle wakeups tenfold; stopping the empty drain
  reduces each idle turn from 64 receives to one (measured 110 `poll`/s).

## 7. Concurrent tests

The final run (all four fixes) attached 512 UEs with 1024/1024 probes and held
them for 600 s. The seven single-UE gates and all six rotating 8-UE sets were
lossless. The paced levels were:

| Level | Sent | Received | Loss | UL / DL |
|---|---|---|---|---|
| 8 | 24,000 | 24,000 | 0 | 4.39 / 4.39 Mbps |
| 16 | 48,000 | 47,914 | 86 | 8.765 / 8.765 Mbps |
| 32 | 96,000 | 96,000 | 0 | 17.562 / 17.562 Mbps |
| 64 | 192,000 | 191,805 | 195 | 35.123 / 35.088 Mbps |

The 86 losses at level 16 were spread evenly over all 16 senders (5–6 each)
with **zero eNB Uu socket drops** and 10% CPU PSI; the 195 at level 64 were
spread over all 64 senders (1–5 each), with a 1,760-frame Uu drop burst at
the level start and 40.7% CPU PSI. Level 32, which had no start burst, was
lossless. The eNB used 10.3% / 14.0% / 25.4% / 46.7% of a core and waited
6.7% / 4.5% / 4.8% / 23.8% of the window at levels 8/16/32/64; it was not
saturated. TCP, PCAP, recovery and the 512-shot Detach passed; the capacity
sweep was not started because the lossless gate failed.

## 8. Before/after

| Measurement | Before | After |
|---|---|---|
| 512-UE paced 8×60 s | 0/24,000 delivered; all active RLC FAILED | 24,000/24,000, lossless |
| Paced 16 | 38,157/48,000 (run 1); 47,994/48,000 (run 2) | 47,914/48,000 — 86 lost |
| Paced 32 | 22,264/96,000 (run 1); 34,535/96,000 (run 2) | 96,000/96,000 — lossless |
| Paced 64 | 13,602/192,000 (run 1); 27,024/192,000 (run 2) | 191,805/192,000 — 195 lost |
| Host CPU PSI (some avg10) | 98.9–99.0% during the 512 failure | 8.9% / 10.0% / 12.6% / 40.7% at levels 8/16/32/64 |
| eNB CPU (level 8) | 62% | 10.3% |
| eNB Uu socket drops | 5,496 (baseline), 160,806 (run 1) | 1,760 (level-64 start only) |
| Idle UE `poll` calls | 5,550–28,700/s | 110/s |
| 8-UE 8×60 s | 24,000/24,000 (8-UE environment) | 24,000/24,000 |
| TCP 64 KB–4 MB | COMPLETE (8-UE, 512) | COMPLETE |
| Recovery 3 rounds | PASS (the activity-aware scheduling work) | PASS (8-UE, 512) |

## 9. Unfinished

The failure is PARTIAL, not a pass: the paced lossless gate still sees a rare
loss (86 of 48,000 at level 16; 195 of 192,000 at level 64). The losses are
uniform across the active UEs, and at level 16 there is no eNB Uu socket drop
at all — so they are not the RLC or Uu-socket failure this phase fixed. Level
32, which ran between them, was lossless and the eNB was below 47% CPU at
level 64. The next step needs per-socket drop counters on the measurement
senders and the echo server (their sockets are not sampled by the host CSV),
plus the isolated EPC's SGW-U/UPF GTP-U socket counters, and a per-packet
first-loss timeline at the level transition. Until that is resolved, the
paced gate stays failed and `LTE_512_UE_SCALE_ACCEPTED` stays false. Capacity
is `NOT_EXECUTED` by the existing policy; the 1 Gbps work stays blocked.

## 10. Next

The exact-SHA CI is green (9/9). The paced 8/16/32/64 lossless gate is the
remaining acceptance step and must pass before any 1 Gbps work; the residual
loss needs the sender/echo-server and isolated SGW-U/UPF socket counters
described in §9. The Uu remains a simulated loopback envelope; no RF, live
EPC path update or 1 Gbps claim is made.

## 11. Evidence

- `docs/history/lte-512-ue-rlc-forensic-baseline.md`
- `docs/history/lte-512-ue-status-ack-analysis.md`
- `docs/history/evidence/512-ue-drain-backoff/` (`rlc/`, `host/`,
  `paced-trace/`, final gate directories)
- The 8-UE summary: `docs/history/evidence/.../master-r1b-8-summary.json`
- The final summary: `docs/history/evidence/.../master-r1b-512-summary.json`
