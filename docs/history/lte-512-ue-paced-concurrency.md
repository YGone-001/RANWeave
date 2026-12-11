# 512-UE paced concurrency

Date: 2026-11-26
Starting SHA: `03c09aa9e6d765f01530a3dbc4adea5fdbe9c64b`
Branch: `develop`. Production Uu/DRB tree was `363544b` at the start; this
phase adds the paced-concurrency code and tests on top.
Host: 6 cores, 7.7 GiB, 4 GiB swap, kernel 6.17.0-35-generic.
All isolated-EPC evidence is local and git-ignored under
`docs/history/evidence/512-ue-paced-concurrency/`.

## 1. Final verdict

| Item | Result |
|---|---|
| PACED_CONCURRENT_TRAFFIC | **FAILED at 512**; PASS in the 8-UE environment |
| 8 UE (60 s, 50 pps/UE) | PASS — 24,000/24,000, loss 0, dup 0, corrupt 0 |
| 16 UE | FAILED at 512 (0 delivered) |
| 32 UE | FAILED at 512 (378 delivered, not a lossless gate) |
| 64 UE | FAILED at 512 (0 delivered) |
| CAPACITY_SWEEP | Not meaningful — the path was in backpressure; 0 delivered |
| BACKPRESSURE | The UE pause engaged at outstanding 75; it did not drain. Root cause below |
| QUEUE_DIAGNOSTICS | PARTIAL — TUN queue, outstanding PDUs, backpressure and per-UE eNB counters recorded; the RLC STATUS starvation is the identified cause |
| Uu PEER FAILURE | PASS — 10.1 s at 512; three instrumented rounds at 8 UEs |
| eNB CONTEXT CLEANUP | PASS |
| S1AP RELEASE | PASS — real Release Request / Command / Complete |
| MME CONTEXT CLEANUP | PASS for the S1 eNB-UE context; the MME retains the EPS session in ECM-IDLE by design and the new Attach replaces it |
| SAME-ENB REATTACH | PASS — 3/3 at 8 UEs, 1/1 at 512 with its own UL/DL probe |
| 511 UE FAILURE ISOLATION | PASS — neighbour probes 0 loss at 8 and 512 |
| TCP FULL-DUPLEX | Tool PASS (64 KB–4 MB SHA-256 equal at 8 UEs); at 512 the UE path was paused and connect timed out |
| PCAP | PASS — five non-zero captures; 4/7 representative UE probes succeeded (1/2/64 were paused) |
| 512 UE FULL REGRESSION | PASS for attach/bearer/DRB/IP/smoke/stability; the paced concurrent part failed |
| 512 UE STABILITY | PASS — 600 s at 512 sessions |
| 512 UE DETACH | PASS — sessions 0, UE processes 0 |
| RESOURCE CLEANUP | PASS — isolated namespace removed, 0 UEs |
| `LTE_512_UE_SCALE_ACCEPTED` | **false** |

## 2. Git and CI

- Starting SHA `03c09aa`; paced-concurrency commits `8a65da4` (paced tools/TCP/probe and the
  Uu runtime callback), `c3cfc83` (the eNB keepalive/release wiring) and
  `75bc80a` (AGENTS and the three design records). Final SHA `75bc80a`.
- GitHub Actions run [45784383432](https://github.com/YGone-001/RANWeave/actions/runs/45784383432)
  completed **success** at the exact SHA
  `75bc80a2a3a5164ca19cb7853b215bed0d54c8ea` (created 2026-11-26T08:34:58Z,
  updated 2026-11-26T08:44:05Z). All 9 jobs passed:
  - Build and test (gcc), Build and test (clang), Test (ASan + UBSan),
    Coverage, Privileged LTE Mobility TUN Integration;
  - Production UE EPS lifecycle (two processes), Production DRB GTP-U User
    Plane (deterministic, blocking), Production UE DRB TUN End-to-End User
    Plane (multi-process, blocking);
  - Harness resource and memory model tests (6 s), including the paced-traffic
    unit tests.
- The C++ suite at the paced-concurrency code: 1022 cases / 144,757 assertions, SUCCESS
  locally and in the CI matrix.
- The paced, PCAP and harness Python tests run in the `harness-resource-tests`
  CI job.

## 3. Concurrent traffic

The paced implementation replaced the multi-UE programme blink test with `tools/lte-paced-traffic.py`:

- absolute monotonic deadlines at a configured pps, bounded catch-up;
- per-UE payload `seq || hash || tag || pattern`, so cross-UE delivery fails
  the tag check;
- warmup, a 60 s measured window, a bounded drain, per-sender JSON and an
  aggregate summary (UL/DL goodput, loss/dup/order/corrupt, RTT percentiles,
  TUN statistics, MemAvailable).

8-UE calibrated lossless profile (the gate that passes):

| Level | pps/UE | Offered | Sent | Received | Loss | Dup | Corrupt | UL/DL |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| 1 | 50 | 0.55 Mbit/s | 500 | 500 | 0 | 0 | 0 | 0.55/0.55 |
| 2 | 50 | 1.10 | 1,000 | 1,000 | 0 | 0 | 0 | 1.10/1.10 |
| 4 | 50 | 2.20 | 2,000 | 2,000 | 0 | 0 | 0 | 2.20/2.20 |
| 8 (10 s) | 50 | 4.4 | 4,000 | 4,000 | 0 | 0 | 0 | 4.39/4.39 |
| 8 (60 s) | 50 | 4.4 | 24,000 | 24,000 | 0 | 0 | 0 | 4.39/4.39 |

With the 512 UE fleet online, the same levels did not pass: 8 UEs delivered
145/24,000; 16 delivered 0; 32 delivered 378/96,000; 64 delivered 0. The
echo endpoint's measured UL was 0. The UE's own log shows the cause: `DRB
uplink backpressure engaged at outstanding-pdus=75`, `backpressure-pauses=1`,
`paused-turns=405583`. The TUN reader paused once and never resumed; the
sender's datagrams then filled the kernel TUN queue and were dropped by the
kernel, not by the UE or the eNB.

The per-UE eNB statistics (UE 1: `radio-ul=172`, while its sender offered
3,000) and the UE's frozen outstanding window show the missing piece is the
**RLC AM STATUS/ACK processing under 512 contexts**: the eNB ticks every DRB
runtime for every elapsed millisecond (`for each ms, for each of 512 DRBs,
Tick()`), and the SRB runtime ticks all 512 contexts. The 512 idle DRBs
consume the loop that must produce the STATUS that would let the one active
UE's window below 16 and resume its TUN reader. The 8-UE environment has the
same code and passes; the failure appears only at the 512-context tick load.

This is the Workstream C configuration item. The targeted optimization is:
tick only entities with outstanding PDUs or recent RX/TX activity (idle 504
DRBs and 512 idle SRBs skipped), keeping the 64/16 backpressure and RLC windows
unchanged, with before/after data. It is not implemented in this commit; the
The first paced 512 gate is therefore FAILED and `LTE_512_UE_SCALE_ACCEPTED` stays
false. No backpressure was removed, no queue was enlarged and the 512 MB
floor was never approached.

## 4. Failure recovery

- Uu peer liveness: an internal `KEEPALIVE` Uu frame every second; the eNB
  releases a peer silent for 10 s with a real S1AP UE Context Release Request
  (`radioNetwork/radio-connection-with-UE-lost`, 21), followed by the MME
  Command and the eNB's Release Complete.
- A mass silence (more than four eligible UEs at one check) is treated as
  local scheduling/transport pressure and releases nothing; only isolated
  silence is an individual failure. This guard was added after a 512 run in
  which a keepalive backlog released 434 live UEs.
- The MME keeps the EPS session in ECM-IDLE; the S1 eNB-UE context is
  released. The new Attach removes/replaces the old session; the MME session
  gauge staying at the fleet size is correct behaviour, not a leak.
- A restarted UE process begins at generation 0; a generation-0 DRB READY on
  the new S1 context is adopted as the fresh baseline and may restate the new
  PDN address. A same-process ECM-IDLE restoration still matches the advanced
  generation. The 8-UE rounds: three kills, 5.0 s detection with the earlier
  threshold, neighbours 0 loss, reattach Attach/AKA/security/bearer/DRB and
  victim probe 0 loss. The 512 round: 10.1 s detection, neighbour 299 0 loss,
  reattach ATTACHED with new IP 10.80.2.2, victim probe 0 loss, 512 sessions
  after (the replaced session).

## 5. TCP

`tools/lte-uu-traffic-probe.cpp` now uses a non-blocking full-duplex poll
loop, 16 KiB chunks, partial I/O handling, half-close, a bounded connect and
SHA-256 on both streams. Through the production UE at 8 UEs:

| Size | Result | SHA-256 |
|---:|---|---|
| 64 KiB | COMPLETE | equal |
| 256 KiB | COMPLETE | equal |
| 1 MiB | COMPLETE | equal |
| 4 MiB | COMPLETE | equal |

At 512 the UE path was in the paused state described in §3, so all four
connects timed out. That is the same user-plane starvation, not a TCP tool
failure; the tool's local and 8-UE results stand.

## 6. PCAP

`tools/lte-pcap-capture.py` performed the preflight (tool, disk, namespaces,
interfaces, unique echo port, representative UEs) and produced:

| File | Bytes | Packets | Interface |
|---|---:|---:|---|
| s1-mme-s1u.pcap | 59,512 | 48 | d10epc/d10e0 |
| pdn-inner.pcap | 56,664 | 40 | d10epc/d10tun |
| s1u-veth.pcap | 59,512 | 48 | d10ue/d10e1 |
| uu-loopback.pcap | 726,760 | 9,437 | d10ue/lo (udp 47100) |
| ue-tun.pcap | 7,104 | 5 | d10ue/d10u0010 |

No file is zero bytes and every file has a non-zero packet count. The
representative UE probes succeeded for 128/256/384/512 and were refused by
the paused path for 1/2/64; the capture evidence is present, and the probe
result is recorded rather than hidden. No authentication material is in the
captures; they stay outside Git.

## 7. 512 UE final acceptance

- Attach: 512; MME sessions 512; EPS AKA, NAS security, default bearer EBI 5,
  DRB, unique PDN IPv4 per UE.
- Smoke: every stage's per-UE 36/1372-byte probes 0 loss; the 512 stage
  1024/1024.
- Stability: 600 s at 512 sessions (all one-second samples 512).
- Failure recovery: one 512-fleet SIGKILL/release/reattach, PASS.
- Detach: 512 production Detach, sessions 0, UE processes 0.
- Resources at 512: MemAvailable 3,494 MB, SwapUsed 2,957 MB, estimate
  3.0 MB/UE; the 512 MB floor was never approached.
- Concurrent paced traffic: FAILED (§3).
- PCAP: PASS (§6).

## 8. Resources

The 3.0 MB/UE host model, the 512 MB floor, the Swap/PSI stops, the 128-UE
cumulative calibration and the 8.6 MiB process-RSS observation are unchanged.
The isolated fleet's final 512 memory: 3,494 MB available, 2,957 MB
SwapUsed, 512 MME sessions. The host's other services were not stopped.

## 9. Shared EPC

This phase used only the isolated the multi-UE programme EPC. The shared EPC was down after its
owner's 17:38 shutdown during the previous phase; the owner has since
restored it. The read-only check at the end of this run found `mmed` present,
`mme_session 4` and `enb_ue 2` — the owner's own state. This phase did not
start, stop, reconfigure or write to the shared EPC, its HSS, OCS or IMS
services.

## 10. Limits and next step

- The 512 paced concurrent gate is the single remaining blocker. The next
  step is the targeted RLC/DRB/SRB tick scheduling optimization (active
  entities only), with before/after queue, retransmission, RTT and goodput
  data, re-running the same 8/16/32/64 lossless profile and the capacity
  sweep at 512 UEs.
- `LTE_512_UE_SCALE_ACCEPTED` remains false until that gate passes.
- GUTI Reallocation, live ECM-IDLE/Service Request, S1 handover and the
  1 Gbps single-UE target remain outside this phase.
- The Uu is a loopback UDP envelope; no RF or live-EPC throughput is claimed.
