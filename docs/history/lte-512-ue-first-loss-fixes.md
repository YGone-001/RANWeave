# 512-UE first-loss fixes

Date: 2026-11-30
Starting SHA: `79cd715` (`develop`)
Host: 6 cores, 7.7 GiB RAM, 4 GiB swap. All scale work used the isolated
Open5GS EPC; the shared laboratory EPC was not started, stopped or modified.

## 1. Final verdict

| Item | Result |
|---|---|
| Overall | **PASS** — every required gate executed and passed |
| Git baseline | PASS — `79cd715`, `develop` = `origin/develop` |
| the drain and idle-backoff work report audit | PASS — the drain and idle-backoff work PARTIAL and its gates inherited |
| Sender socket instrumentation | PASS — SO_RXQ_OVFL, errors, queues, inode, timeline, missing ranges |
| Echo socket instrumentation | PASS — per-tag sequence trace, SO_RXQ_OVFL, send/receive errors, queue peak |
| SGW-U / PGW-U socket audit | PASS — `tools/lte-epc-socket-sampler.py`, PID/FD/inode mapping |
| eNB Uu / S1-U correlation | PASS — `tools/lte-r1c-host-sampler.py` |
| First-loss timeline | PASS — `docs/history/lte-512-ue-first-loss-analysis.md` |
| 16 UE failure reproduction | PASS — 66 and 123 lost, echo socket matched |
| 64 UE failure reproduction | PASS — 727 lost, all downlink at the eNB S1-U socket |
| 32 UE lossless comparison | PASS — 96,000/96,000 |
| Startup burst analysis | PASS — T+0 drop burst, Uu/S1-U/echo queues |
| Root cause | PASS — echo receive loop + eNB S1-U starvation |
| Minimal production fix | PASS — batched echo drain, S1-U-first with a 64 budget |
| 8/16/32/64 lossless | PASS — three consecutive sequences, 12/12 levels zero loss |
| Three consecutive runs | PASS — rounds 1–3, 8/16/32/64 each |
| Per-UE integrity | PASS — every sender 3,000/3,000, dup 0, corrupt 0 |
| TCP | PASS — 64 KB/256 KB/1 MB/4 MB, SHA-256 equal |
| PCAP | PASS — 5 non-empty captures (72/70/72/3,583/10 packets) |
| Failure recovery | PASS — UE300 detected 10.5 s, neighbour OK, reattach ATTACHED |
| 600 s stability | PASS — 512 sessions, 1024/1024 probes |
| 512 Detach | PASS — 512 to 0 |
| Resource cleanup | PASS — 0 UEs, isolated EPC stopped, shared EPC untouched |
| Capacity sweep | PASS — 8 UE × 50/100/200/400/800 pps/UE executed after the lossless gate |
| the ECM-IDLE work–the real-EPC work regression | PASS — 1031/1031 C++ cases, 53/53 harness tests |
| GCC/Clang/Sanitizer/Coverage | PASS — GitHub Actions “Test” #96 on the exact SHA |
| GitHub CI | PASS — 9/9 jobs on `5fe0334` (run 46369946315) |
| `LTE_512_UE_SCALE_ACCEPTED` | **true** — all 24 conditions pass, including the exact-SHA CI |

## 2. Root cause

the drain and idle-backoff work left 86 losses at 16 UEs and 195 at 64 UEs. the first-loss work's per-sequence and
per-socket evidence places them at two different receive queues:

1. **Echo server receive queue (uplink).** The echo server was a single
   thread doing `poll(100 ms)` and one `recvfrom` per wakeup, with a
   synchronous result-file write every 100 ms in the packet loop. A 50–100 ms
   scheduling or file-I/O stall fills the 212,992-byte queue (about 150 probe
   packets at 1,372 B), and the kernel drops whole datagrams.
   - 16 UE run 2: 47,934/48,000, 66 lost; 64 uplink before the echo and 2
     downlink; echo `SO_RXQ_OVFL=64`, sender sockets 0.
   - 16 UE run 3: 47,877/48,000, 123 lost; 122 uplink; echo drops 122.
   - The echo inode/PID and the per-UE tags are in the first-loss report.
2. **eNB S1-U receive queue (downlink).** At 64 UEs the Uu burst starved the
   GTP-U receive socket; the eNB drained only 16 S1-U packets per poll. The
   212,992-byte S1-U queue reached 161,280 bytes and dropped 574 PDUs in the
   start second; the application lost 727 sequences, **all downlink**, while
   the echo received all 208,000 and the sender sockets reported zero drops.
   The S1-U PCAP holds 128 TEIDs (64 UE × two directions), 3,250 packets per
   TEID, so the loss is after the SGW-U/PGW-U send and at the eNB socket.
   The Uu drops (3,330 at the start) are RLC-recovered; the S1-U drops are
   above RLC and unrecoverable.

## 3. Socket statistics

| Socket | Buffer | Peak queue | Drops | Evidence |
|---|---:|---:|---:|---|
| Sender (64 UE) | 212,992 | 0 | 0 | sender `sock.proc_drops=0`, `rxq_ovfl=0` |
| Echo (pre-fix 16 UE) | 212,992 | 1,372 | 64 / 122 | `SO_RXQ_OVFL`, `.sock.jsonl` |
| Echo (pre-fix 64 UE, capture) | 212,992 | 1,372 | 588 | `SO_RXQ_OVFL` |
| Echo (fixed, no capture 64 UE) | 212,992 | 1,372 | 0 | `SO_RXQ_OVFL` |
| eNB Uu | 212,992 | 38,784 | 3,330 (start) | host sampler |
| eNB S1-U (pre-fix 64 UE) | 212,992 | 161,280 | 574 | host sampler |
| eNB S1-U (fixed 64 UE) | 212,992 | — | 0 | host sampler, three runs |

The socket buffers and `rmem_max` (212,992) were not changed.

## 4. First-loss timeline

| Level | Run | Sent | Received | Loss | UL before echo | DL after echo | First boundary |
|---|---:|---:|---:|---:|---:|---:|---|
| 16 | 2 | 48,000 | 47,934 | 66 | 64 | 2 | echo socket |
| 16 | 3 | 48,000 | 47,877 | 123 | 122 | 1 | echo socket |
| 32 | 1 | 96,000 | 96,000 | 0 | 0 | 0 | none |
| 64 | pre-fix | 192,000 | 191,273 | 727 | 0 | 727 | eNB S1-U socket |
| 64 | fixed 1 | 192,000 | 192,000 | 0 | 0 | 0 | none |
| 64 | fixed 2 | 192,000 | 192,000 | 0 | 0 | 0 | none |
| 64 | fixed 3 | 192,000 | 192,000 | 0 | 0 | 0 | none |

The first missing measured sequences at 64 UE were 299–333, about one second
into the measured window; the eNB S1-U and echo queues both show the start
burst. Details, TEID/UE examples and PCAP paths are in
`docs/history/lte-512-ue-first-loss-analysis.md`.

## 5. Concurrent final acceptance

The final acceptance used one live 512-UE fleet. A fleet-only phase reset the
isolated EPC, started the eNB and attached 512 UEs in batches of 2 with
`tools/lte-multi-ue-scale.py`; it recorded **1024/1024 stage probes**, 512
sessions and a **600 s** stability hold. Before the gates, the optimized
sender was validated at level 64 on the same fleet: **three consecutive
192,000/192,000** runs with `s1u_drops=0` and echo drops 0.

The gates-only phase then passed every gate on that fleet:

- Seven single-UE gates: 3,000/3,000 each.
- Six rotating 8-UE sets: 24,000/24,000 each.
- Three consecutive 8/16/32/64 sequences (12 level runs):

| Level | Sent per round | Received | Loss | Dup | Corrupt |
|---|---:|---:|---:|---:|---:|
| 8 | 24,000 | 24,000 | 0 | 0 | 0 |
| 16 | 48,000 | 48,000 | 0 | 0 | 0 |
| 32 | 96,000 | 96,000 | 0 | 0 | 0 |
| 64 | 192,000 | 192,000 | 0 | 0 | 0 |

- Capacity after the lossless gate: 8 UEs at 50/100/200/400/800 pps/UE
  (4.4/8.8/17.6/35.1/70.2 Mbps offered). The first sweep was lossless through
  35.1 Mbps and lost 15/128,000 at 70.2 Mbps; the sampled rerun (host/EPC
  socket samplers running) lost 0/128,000 at 70.2 Mbps. Both runs are recorded;
  the 70.2 Mbps point is the capacity boundary, not a gate.
- TCP 64 KB, 256 KB, 1 MB, 4 MB: COMPLETE, SHA-256 sent = received.
- PCAP: five non-empty captures (S1-MME/S1-U, PDN inner, S1-U veth, Uu
  loopback, UE TUN).
- Recovery: UE 300 released 10.5 s after kill, neighbour 299 unaffected,
  same-eNB reattach ATTACHED, victim probe OK, 512 sessions after.
- 512 Detach: 512 → 0 sessions and UE processes; cleanup left 0 test UEs and
  removed the isolated EPC namespace; the shared EPC was not started, stopped
  or modified.

A prior full acceptance (before the sender CPU optimization) passed the same
fleet/single/rotation/8/16/32/TCP/PCAP/recovery/Detach gates and stopped at
round 1 level 64 with 14 lost; that evidence is preserved under
`final-run1-partial/`. The sender template change (byte-identical payload) was
then validated and the final run above passed every level.

## 6. Performance and resources

| Measurement | Value |
|---|---|
| 512 fleet memory | MemAvailable 3,415 MB after 512 attach; floor 512 MB never approached |
| Lossless-round memory | minimum 2,899 MB |
| CPU PSI (lossless rounds) | max 21.55% (was 42.8% before the sender templates) |
| eNB S1-U drops | 0 across all 12 lossless levels |
| eNB S1-U queue peak | 55,296 bytes |
| Echo `SO_RXQ_OVFL` drops | 0 |
| Uu socket drops | 2,905 in one sample, RLC-recovered |
| Capacity 70.2 Mbps | 128,000/128,000 sampled; 127,985/128,000 in the unsampled first sweep |
| TCP goodput | 23.2 / 49.2 / ~ / ~ Mbps (64 KB–4 MB) |
| RTT p95 (50 pps/UE) | ~19.5 ms at 16–64 UEs |

The 50 pps/UE, 60 s measured window, 5 s warmup, 3 s drain, payload,
sequence/hash/tag and UE counts are unchanged; the socket buffers and
`rmem_max` (212,992) are unchanged. The 70.2 Mbps capacity point is not a
1 Gbps claim; single-UE 1 Gbps remains part of the performance work.

## 7. Git and CI

- Starting SHA `79cd715`; final SHA
  `5fe0334fc1eff314fb7ee3081ab61e4842f0937b` on `develop`;
  `origin/develop` matches after the owner's push.
- the first-loss work commits: `e4dc17b` (first-loss evidence, echo/S1-U drains, sender
  templates, capacity dispatch) and `5fe0334` (AGENTS/docs records,
  capability).
- GitHub Actions “Test” #96 (push, run
  [46369946315](https://github.com/YGone-001/RANWeave/actions/runs/46369946315))
  completed **success** on the exact SHA, 2026-11-30T07:04:06Z.
- All 9 jobs passed: Build and test (gcc), Build and test (clang), Test
  (ASan + UBSan), Coverage, Harness resource and memory model tests,
  Privileged LTE Mobility TUN Integration, Production DRB GTP-U User Plane
  (deterministic, blocking), Production UE DRB TUN End-to-End User Plane
  (multi-process, blocking), Production UE EPS lifecycle (two processes).
- Local Release suite after the final commit: 1031/1031; harness unit tests
  53/53.

## 8. Unfinished

- Capacity at 70.2 Mbps is the boundary: 127,985/128,000 in the first sweep
  and 128,000/128,000 in the sampled rerun. It is a result, not a gate. The
  35.1 Mbps point is lossless in both. No 1 Gbps claim.
- No other gate is PARTIAL or NOT_EXECUTED.

## 9. Final capability

```text
LTE_512_UE_SCALE_ACCEPTED = true
```

All 24 conditions in the first-loss work prompt pass on the recorded evidence, including
the exact-SHA GitHub Actions run (9/9 jobs, run 46369946315, §7).