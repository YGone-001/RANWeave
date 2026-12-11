# TCP RTT attribution

TCP RTT and ACK-path latency attribution on the isolated single-UE path.
Baseline `ec4f3bb` (CI #98, 9/9). Diagnostic phase; no optimisation is applied.
Isolated EPC only; the shared owner EPC was never attached or loaded.

```text
REPOSITORY_BASELINE_VERIFIED    ACCEPTED
ISOLATED_EPC_PATH_VERIFIED      ACCEPTED
TCP_SRTT_REPRODUCED             CONFIRMED (34.49 / 35.01 / 35.63 ms mean, UL4 x3)
TCP_CWND_LIMIT_STATUS           CONFIRMED_AS_CONSEQUENCE
TCP_ACK_RETURN_PATH_DELAY       2.65-2.70 ms (S1-U -> UE TUN); EPC return 0.02-0.03 ms
RLC_AM_STATUS_DELAY             BOUNDED <= 2.7 ms; not the cause
UE_UU_PUMP_SCHEDULER_DELAY      CONFIRMED_DOMINANT (~27 ms of the 31 ms UE->eNB hop)
EPC_FORWARDING_DELAY            0.017-0.044 ms forward, 0.018-0.025 ms return
HOST_CO_TENANCY_EFFECT          CONFIRMED_AND_QUANTIFIED
RTT_COMPONENT_CLOSURE           ACCEPTED (1.2-2.5 % of the measured round trip)
UL_TCP_DIAGNOSTIC_STATUS        150.92 / 151.21 / 149.16 Mbit/s (quiet host)
DL_TCP_DIAGNOSTIC_STATUS        152.37 / 153.83 Mbit/s
PERF_P1_SUSTAINED_STATUS        NOT_MEASURED
SHARED_EPC_INTEGRITY            PASS
ENGINEERING_ACCEPTANCE          PARTIALLY_ACCEPTED (doc commit 4f97124 pushed, CI #99 9/9 green)
```

## 1. Baseline

| Item | Value |
|---|---|
| HEAD / `origin/develop` at phase start | `ec4f3bb4f3a7820cacd5b45bcf7336f721c7a5ad` (clean) |
| Final HEAD / `origin/develop` | `4f971247ed6534e985aaf312e60f14538e0cd77b` (documentation commit, pushed) |
| `origin/master` | `4f45e18` frozen |
| CI run 46395126607 | `Test` #98 on `ec4f3bb`, success, 9/9 |
| CI run 46555869878 | `Test` #99 on `4f97124`, **success, 9/9 jobs** (public API, exact SHA) |
| `build/lte-enb` | `4fa57481…` |
| `build/lte-ue` | `6ab9ec94…` (unchanged at the end; candidates ran from `/tmp` copies) |
| Host | 6 vCPU, kernel 6.17.0-35, `rmem_max/default` 212,992 |

## 2. Environment and path proof

Fresh `icue`/`icepc` pair: private Open5GS (HSS, MME, SGW-C, SGW-U, SMF, PCRF,
UPF + fresh mongod, DB `xcloud_d10`, 512 generated subscribers, `ictun`
10.80.0.1/16), veths `ich0/ich1` (10.110.0.0/24) and `ice0/ice1`
(10.97.0.1 + 10.98.0.1/32 ↔ 10.97.0.2), Uu 127.0.0.1:47100. `d10ue`,
`d10h0/d10h1` and their rules were left untouched; the new UE rule is priority
10001 inside `icue` only. Every run used a fresh eNB and a fresh EPS attach.

Path proof: `ip route get 10.98.0.1 from <ue>` → `dev icu0010 table 10001`;
unbound → `via 10.110.0.1` (dead end); ping 0 % loss. Five captures per run
(UE TUN, Uu loopback, S1-U veth, SGW-U/PGW-U GTP-U on `icepc` loopback, PDN
TUN), **0 packets dropped by kernel** in every capture used.

## 3. Instrumentation cost (measured, not assumed)

| Instrumentation | UL4 goodput (Mbit/s) |
|---|---:|
| none (control) | 150.24 |
| + 4 captures + 250 ms `ss` | 151.64 |
| + internal GTP-U capture | 150.10 |
| + all captures + all sampling | 150.51 |
| RLC forensics, full events | 92.26 |
| RLC forensics, anomaly mode | 94.53 / 94.55 / 94.71 |

Captures and TCP sampling are free within noise; **any enabled RLC forensics
costs ~37 %** (every event builds a record and takes the global mutex even in
anomaly mode). Measured runs therefore keep it off; its data is used only for
RLC counters, never for throughput.

## 4. Method

The inner IP/TCP headers are in clear at the UE TUN, at the eNB S1-U inside
GTP-U, and at the PDN TUN. Each uplink segment is matched **by 5-tuple, seq,
len and ack** across those three captures (same host clock, so PCAP timestamps
are directly comparable). The round trip is then split per hop; nothing is
inferred from a mismatched window.

## 5. Results — round trip (UL4, quiet host)

Per-run medians, three independent repetitions:

| Run | Client RTT | TUN→S1-U | EPC fwd | Server turn | EPC return | S1-U→TUN | Sum | Closure |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| rep1 (mean) | 34.49 | 31.25 | 0.044 | 0.070 | 0.025 | 2.69 | 34.08 | 1.2 % |
| rep2 (p50) | 35.01 | 31.41 | 0.017 | 0.042 | 0.018 | 2.65 | 34.14 | 2.5 % |
| rep3 (p50) | 35.63 | 32.08 | 0.017 | 0.041 | 0.018 | 2.70 | 34.86 | 2.2 % |

- **The EPC and the server are exonerated**: forward 0.017–0.044 ms, return
  0.018–0.025 ms, server turnaround 0.041–0.070 ms.
- **The ACK return path is not the cause**: 2.65–2.70 ms at the S1-U→UE TUN hop.
- **The delay is inside RANWeave, before the S1-U**: 31.2–32.1 ms between the
  UE TUN and the eNB S1-U, with a minimum of **1.45 ms**. The difference is a
  standing queue.

Per-flow RTT (rep1): 34.17 ms for the main flow; cwnd 82–197 segments;
`rwnd_limited` 8–26 ms of 10 s; `snd_wnd` 0.4–2.0 MB; socket queues 9–32 KB.
The flow is congestion-window limited at the measured RTT, which is the
*consequence*, not the cause.

## 6. Results — where the 31 ms sits

Per-millisecond packet-series lag between boundaries (drift-free, aggregate):

- Uu uplink data → S1-U GTP-U: **4 ms** (Pearson 0.90) — the eNB's 64-frame
  batch turnaround (13.4k pps / 64 = 210 turns/s ≈ 4.8 ms per turn).
- Therefore the UE side of the hop is **≈ 27 ms**, of which the zero-queue path
  minimum is 1.45 ms: about **26 ms is packets waiting in the UE TUN queue**
  before the UE reads them.

The arithmetic closes on the read policy: 16 packets per turn at ≈1.19 ms per
turn is **13.4k pps**, and 13.4k × 1400 B × 8 = **150 Mbit/s** — exactly the
measured plateau. The single-stream control (150.66 / 152.83 Mbit/s) reaches the
same ceiling, so this is not a per-flow cwnd artifact.

A doubled TUN read budget (16→64) was built and interleaved as an A/B, but the
host regime changed mid-test (see §7) and both arms were identical
(99.1/98.8/100.2 vs 101.8/99.2/100.0), so the change is **not** claimed and was
reverted. Its validation needs a quiet host.

## 7. Results — host co-tenancy

At 18:41 a second agent process (`node`, 27–42 % of a core, 1.1 GB RSS) began
running on the same host, alongside the existing `qoderclicn` (14 %).

| | Quiet (18:30–18:40) | Contended (18:41+) |
|---|---|---|
| UL4 goodput | 149.2–151.2 | 98.8–100.2 |
| Client RTT p50 | 35.1 ms | 47.1 ms |
| UE TUN→S1-U | 31.5 ms | 45.2 ms |
| eNB / UE CPU | 75 % / 70 % | 55 % / 76 % |

The mechanism is the same queue: with fewer cycles the UE drains the TUN more
slowly, the standing queue and RTT grow, and TCP backs off. This is a measured
component of this environment, not an explanation of the product's performance,
and no foreign process was touched.

## 8. RLC AM / STATUS (protocol kept separate)

The UE-side anomaly trace from a labelled contended run (12 s) records 19,894
STATUS received, 1,564 STATUS sent, 173 retransmissions, 165 poll expiries and
18 out-of-window events. Because the whole ACK return hop (which contains the
eNB's RLC DL path and the UE's RLC delivery) is only 2.65–2.70 ms, no RLC AM
STATUS mechanism can account for 30 ms. A repeated STATUS is not a TCP ACK and
was not treated as one.

## 9. Root-cause decision

| Candidate | Verdict |
|---|---|
| `UE_TUN_TO_DRB_DELAY` | **CONFIRMED** — ~26 ms standing TUN queue |
| `UE_UU_PUMP_SCHEDULER_DELAY` | **CONFIRMED (same mechanism)** — 16/turn at ~1.19 ms/turn = 13.4k pps |
| `ENB_RLC_AM_DELAY` / `ENB_S1U_TO_DRB_DELAY` | minor — 4 ms batch turnaround |
| `Uu_TRANSPORT_DELAY` | not separable from the eNB batch in this capture; bounded by the 4 ms lag |
| `SGWU_FORWARDING_DELAY` / `PGWU_FORWARDING_DELAY` | **excluded** — 0.017–0.044 ms |
| `TCP_ACK_RETURN_DELAY` | not the cause — 2.7 ms |
| `TCP_CWND_LIMIT` | confirmed as the *consequence* at the measured RTT |
| `TCP_RECEIVE_WINDOW_LIMIT` | excluded — window ≫ BDP |
| `HOST_SCHEDULER_DELAY` / `HOST_CO_TENANCY_EFFECT` | **confirmed and quantified** (§7) |
| `MEASUREMENT_WINDOW_ARTIFACT` | excluded — seq-matched boundaries close within 1.2–2.5 % |
| `RTT_ROOT_CAUSE_NOT_ESTABLISHED` | not needed — the closure is established |

## 10. Next engineering action (proposal, not applied)

**In RANWeave:** raise the UE TUN read budget from 16 to 64 packets per turn
(same bound as the Uu drain), keeping arrival order, the 64/16 DRB watermark,
the RLC window and all buffers unchanged. Expected: the standing TUN queue
disappears, RTT falls from ~35 ms toward the ~5 ms path latency, and the
cwnd-limited rate rises until the next real limit (UE per-packet CPU, estimated
~19k pps ≈ 210 Mbit/s from 70 % of a core at 13.4k pps).

**Required validation:** interleaved A/B (16 vs 64) on a host with no foreign
agent, three pairs, and the same seq-matched closure; only then may it be kept.

**Outside RANWeave:** nothing. The EPC and server contribute <0.15 ms.

## 11. Exact commands (abridged)

```bash
bash /tmp/iapa/epc-c/start.sh                     # icepc + icue + ictun + 512 subs
bash /tmp/iapa/ic-restart-enb-notrace.sh          # eNB, waits S1 Setup accepted
IP=$(bash /tmp/iapa/ic-restart-ue.sh <bin>)       # UE, waits DRB user plane, fixes rule 10001
bash /tmp/iapa/ic-run.sh ul 4 225M <port> <out> <ip>   # iperf3 + 5 captures + ss + clock
python3 /tmp/iapa/rtt-analyze.py --tun … --s1u … --pdn … --internal … --out rtt.json
python3 /tmp/iapa/lag-estimate.py --tun … --uu … --s1u … --out lag.json
```

Evidence: `docs/history/evidence/tcp-rtt-attribution/` — per-run `iperf.json`, sampler,
`ss` samples, `rtt.json`, clock offsets, rep-1 PCAPs for UL4/UL1/DL4, the
contended forensics trace, and the analysis tools.

## 12. Cleanup and integrity

- `lte-ue`, `lte-enb`, `iperf3`, `tcpdump`: none running.
- `icue`/`icepc` and their veths/`ictun` removed; `d10ue`, `d10h0/d10h1` and
  their rules intact.
- Shared EPC: same six NF PIDs, exe hashes, socket inodes and zero drops;
  `rmem_max/default` still 212,992 everywhere; no shared subscriber, balance,
  sysctl, qdisc, affinity or scheduler setting written. Only the owner's own
  live sessions and volatile counters moved. Post-phase fingerprint:
  `docs/history/evidence/s0-after.txt` (the only diffs are the RANWeave HEAD
  and the two pending documentation edits).
- Historical results preserved: 662.9 Mbit/s DL4 baseline, 947.24 Mbit/s
  tuned-host/Release-EPC DL4, ~150 Mbit/s isolated diagnostic remain distinct.

## 13. Local tests and delivery

The full Release suite ran after the documentation change: **1031/1031 passed**
(41.0 s). Commit `4f971247ed6534e985aaf312e60f14538e0cd77b`
(`docs: record the isolated tcp rtt attribution`) was pushed by the owner;
`origin/develop` matches, and workflow `Test` run **46555869878** (#99)
completed **success** on that exact SHA at 2026-12-01T01:53Z with all nine jobs
green (gcc, clang, ASan+UBSan, Coverage, Harness resource/memory, Privileged LTE
Mobility TUN, Production DRB GTP-U, Production UE DRB TUN end-to-end,
Production UE EPS lifecycle), re-verified through the public API. Two
documentation files only; no production source change was kept.

## 14. Unresolved limitations

1. The conclusive TUN-budget A/B is pending a quiet host; the co-tenancy run is
   reported, not hidden.
2. The Uu transport and the eNB batch are not separable beyond the 4 ms lag;
   the UE share is derived as the remainder of a closed sum.
3. The lag estimate is aggregate and assumes a stationary series over the window.
4. Only the UE side's anomaly trace survived the last restart; the eNB-side RLC
   trace was not collected in that run.
5. A 10 s diagnostic is not sustained acceptance; `PERF-P1` remains below target.

## 15. Engineering conclusion

The 30–36 ms SRTT reproduces at 34.5–35.6 ms and **closes per hop**: 31.3 ms is
the UE TUN→S1-U leg, and inside it ~26 ms is a standing queue in front of the
UE's bounded TUN reader; the EPC and server together contribute 0.08–0.14 ms,
and the ACK return hop 2.7 ms. The bottleneck is RANWeave's UE TUN read
cadence, not Open5GS and not the network path, and the cwnd limit is its
consequence.

`ENGINEERING_ACCEPTANCE = PARTIALLY_ACCEPTED`: the attribution and closure are
accepted; the candidate fix is proposed but unproven because host co-tenancy
invalidated its A/B. No tracked code change was kept; documentation records the
measured rule.
