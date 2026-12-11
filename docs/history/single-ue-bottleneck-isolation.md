# Single-UE bottleneck isolation

Isolated single-UE data-path bottleneck isolation and targeted optimisation.
Baseline `2f96137` (code identical to `5fe0334`; last commit is AGENTS.md only).
Work done on host `morun`, 2026-11-30. Isolated EPC only; the shared owner EPC
was never attached, loaded or modified.

```text
UE_TUN_UPLINK_LOSS_STATUS          ATTRIBUTED_NOT_ELIMINATED
DRB_BACKPRESSURE_ATTRIBUTION       NECESSARY_STABILITY_CONSTRAINT
RLC_AM_RETRANSMISSION_ATTRIBUTION  IN_FLIGHT_CAP_PROTECTS_RLC
ENB_S1U_DOWNLINK_LOSS_STATUS       CONFIRMED_REPRODUCED_NOT_ELIMINATED
SOCKET_BUFFER_EFFECTIVE_VALUE      212,992 usable (4 MiB request refused by design)
UPLINK_GOODPUT_IMPROVEMENT         NOT_ESTABLISHED
DOWNLINK_GOODPUT_IMPROVEMENT       NOT_ESTABLISHED
A_B_REPRODUCIBILITY                HIGH
PERF_P1_SUSTAINED_STATUS           NOT_MEASURED (60 s window not run)
SHARED_EPC_INTEGRITY               PASS
ENGINEERING_ACCEPTANCE             PARTIALLY_ACCEPTED (doc commit ec4f3bb pushed, CI #98 9/9 green)
```

## 1. Baseline

| Item | Value |
|---|---|
| HEAD / `origin/develop` at phase start | `2f96137` (clean worktree) |
| Final HEAD / `origin/develop` | `ec4f3bb4f3a7820cacd5b45bcf7336f721c7a5ad` (documentation commit, pushed) |
| `origin/master` | `4f45e18` frozen |
| CI run 46382771934 | `Test` #97 on `2f96137`, success, 9/9 jobs |
| CI run 46395126607 | `Test` #98 on `ec4f3bb`, **success, 9/9 jobs** (public API, exact SHA) |
| `build/lte-enb` | `4fa57481…` (unchanged through the phase) |
| `build/lte-ue` | `6ab9ec94…` (unchanged at the end) |

No candidate binary was installed over `build/`; every A/B arm ran from
`/tmp/iapa/bin/<arm>/lte-ue|enb`, so the shipped binaries are exactly the
verified baseline.

## 2. Environment (new, isolated)

`ibepc` (Open5GS: HSS, MME, SGW-C, SGW-U, SMF, PCRF, UPF + fresh mongod, DB
`xcloud_d10`, 512 generated subscribers, `ibtun` 10.80.0.1/16) and `ibue` (eNB +
one production UE, Uu on 127.0.0.1:47100). Veths `ibh0/ibh1` (10.99.0.1/.2) and
`ibe0/ibe1` (10.97.0.1 + 10.98.0.1/32 ↔ 10.97.0.2). The pre-existing `d10ue`,
`d10h0/d10h1` and its rules were audited and left untouched; the new UE rule
was priority 10001 inside `ibue` only.

Path proof: `ip route get 10.98.0.1 from <ue>` → `dev ibu0010 table 10001`;
unbound lookup → `via 10.99.0.1` (dead end); ping 0 % loss through radio, S1-U
and UPF. Every run restarted the UE, so each arm is a fresh EPS attach (the eNB
releases a silent peer after 10 s, which the restart helper waits for).

## 3. UE TUN receive path (source audit)

`src/lte/ue/app.cpp`:

- The TUN is read in the main loop after the Uu pump, at most **16 packets per
  turn** (`packetBudget < 16`), each as one IP packet validated against the
  assigned `/32` and routed by TFT.
- There is **no queue between TUN and DRB**: a read is submitted immediately to
  `DrbRuntime::SubmitIp`, or dropped and counted (`accessUnavailableDrops`,
  `bearerInactiveDrops`).
- The 64-PDU watermark is enforced in the loop head: `MaxOutstandingPdus()`
  (largest per-bearer RLC in-flight count) ≥ 64 pauses TUN reading; ≤ 16
  resumes. A paused turn reads nothing.
- The loop waits 1 ms on the Uu socket when busy, 10 ms when idle, and advances
  RLC entities on elapsed milliseconds (the drain and idle-backoff work), never once per tick.

Measured consequences: at the 720 Mbit/s UDP offer the kernel dropped 694,774
datagrams **on the TUN queue** while the radio carried everything it received
(the bottleneck isolation work); at TCP rates the TUN dropped only 142 of 161,471, so the TUN was not
the TCP limiter. No queue was enlarged and no buffering was added.

## 4. Backpressure and RLC AM

Source: `DrbRuntime::MaxOutstandingPdus` is `max` over bearers of
`Rlc().OutstandingPdus()`; `DrbBearer::OutstandingPdus` is the AM transmit
window occupancy, so the watermark is a pure in-flight cap.

A/B (interleaved, fresh UE each run, UL4 4×225 M, `-t 10 -O 2`):

| Arm | UL goodput (Mbit/s) | pause events | RLC retx | NACKs | out-of-window | CPU eNB/UE |
|---|---|---:|---:|---:|---:|---|
| 64/16 (production) | 151.53 / 150.41 / 150.78 | 239 / 243 / 239 | 300 | 0 | 0 | 74-76 % / 70-72 % |
| 128/32 | 148.67 / 149.37 / 149.60 | 120 / 115 / 121 | 1,312-1,388 | 2,032-2,188 | 29-41 | 74-75 % / 70-71 % |

The doubled watermark halves the pauses and changes **nothing** in goodput
(−1.1 Mbit/s, inside the 6.8 Mbit/s baseline spread) while introducing NACKs
and out-of-window events the production value never produces. Conclusion:
**64/16 is a stability constraint, not a conservative cap.** Reverted.

The uplink ceiling is TCP-cwnd-limited by a **~30-36 ms client srtt** (cwnd
82-197 segments, `rwnd_limited` only 8-26 ms of 10 s, snd_wnd 0.4-2.0 MB, socket
queues 9-32 KB, CPU 70-76 %). It is not the watermark, not a socket buffer and
not CPU saturation. Reducing ACK-path latency is the open question and was not
solved in this phase.

RLC AM correctness under the production watermark: UL `txnew` 169,681,
`retx` 300 (0.18 %), `nacks` 0, `oow` 0, `failed-sn` 65535, state ACTIVE.
The 24.7 % byte-identical *downlink* Uu frames measured in the bottleneck isolation work are not
proof of radio loss: a byte-identical RLC STATUS report is a legitimate repeat,
and the eNB Uu socket recorded zero drops; they are recorded as
`RLC_AM_RETRANSMISSION_ATTRIBUTION = IN_FLIGHT_CAP_PROTECTS_RLC`, not as loss.

## 5. eNB S1-U receive buffer

Source: `S1uEndpoint::poll(budget)` drains up to `budget` datagrams;
`DrainUserPlane` calls `multiplexer.poll(16, 64)` up to 8 batches per turn, S1-U
before Uu. `s1u.receiveBufferBytes` exists, is validated to 64 MiB, and
`ConfigureReceiveBuffer` refuses a kernel-capped request (`applied` requires
`effective ≥ 2 × request`).

Baseline downlink (interleaved, fresh UE each run, DL4 4×225 M):

| Arm | DL goodput (Mbit/s) | eNB S1-U drops | S1-U queue peak |
|---|---|---:|---:|
| production (batch 64) | 154.78 / 147.95 / 154.46 (and 154.66/153.09/155.50) | 1,556-2,081 per run | 11.5-177.4 KB of 212,992 |
| batch 192 | 152.99 / 153.83 / 154.56 | 1,831-1,969 | — |

A batch large enough to empty a full default-budget queue changes neither drops
nor goodput, so the overflow is a **scheduling stall**, not a batch-depth
problem. Reverted.

Buffer enlargement was **not possible and was not attempted outside the rules**:

- `ip netns exec ibue sh -c 'echo 8388608 > /proc/sys/net/core/rmem_max'` →
  `Permission denied` (full `CapEff`); the namespace-scoped change could not be
  demonstrated, so no sysctl was modified. Host and shared values stayed
  212,992 (verified before and after).
- Starting the eNB with `s1u.receiveBufferBytes: 4194304` correctly refused:
  `SO_RCVBUF request of 4194304 bytes was capped: effective 425984 bytes
  (212992 bytes usable) means net.core.rmem_max is lower than the request`.
  This is the designed fail-closed behaviour; no `SO_RCVBUFFORCE`.

## 6. A/B method and reproducibility

- One variable per comparison, interleaved arms, three repetitions each, fresh
  attach per run, same profile (`start.test_start`: 4 streams, omit 2, duration
  10, 225 Mbit/s, reverse 0/1).
- Capture: UE TUN, Uu loopback, S1-U veth, UPF TUN; `-s 96`, **0 packets
  dropped by kernel** in every capture used.
- Sampling: 250 ms per-socket/iface/thread JSONL + mid-run `ss -tinm` at both
  ends.
- Within-arm spread: UL ≤ 0.9 Mbit/s (0.6 %), DL up to 6.8 Mbit/s (4.4 %). No
  claim is made below that spread.

## 7. Exact commands (abridged)

```bash
bash /tmp/iapa/epc-b/start.sh                       # ibepc + ibue + ibtun + 512 subs
bash /tmp/iapa/restart-enb.sh <cfg> <bin>           # eNB in ibue, waits S1 Setup accepted
IP=$(bash /tmp/iapa/ue-restart.sh <bin>)            # UE, waits DRB user plane, fixes rule 10001
bash /tmp/iapa/run-b.sh {ul|dl} <port> <out> <ip>   # iperf3 -P 4 -b 225M -t 10 -O 2 -J + captures + sampler
```

Evidence: `docs/history/evidence/bottleneck-isolation/` — `baseline-a.txt`, per-run
`iperf.json`, `sampler.jsonl`, `analysis.json/md`, `ss-*`, UE trace, and 16
PCAPs (rep-1 of each arm).

## 8. Cleanup verification

- `lte-ue`, `lte-enb`, `iperf3`, `tcpdump`: none running.
- `ibepc`/`ibue` deleted with their veths and `ibtun`; only `d10ue` and
  `d10h0/d10h1` remain, with its eight pre-existing rules intact.
- Shared core unchanged: same six NF PIDs and exe hashes, same socket inodes
  and zero drops, OCS balance and gap identical (only NF uptime, host counters
  and the owner's own live sessions moved). No shared document, subscriber,
  balance, sysctl, qdisc, affinity or scheduler setting was written.
- `rmem_max/default = 212,992` in the host and everywhere; no sysctl was
  changed anywhere.

## 9. What was changed

**No production source change was kept.** Two candidates were implemented,
measured and reverted because they produced no gain (watermark) or no effect
(S1-U batch); both remain in the record as negative results. Tracked changes are
documentation only:

- `AGENTS.md`: the 64/16 watermark is recorded as a stability constraint with
  the A/B evidence.
- `docs/performance/lte-single-ue-1gbps-benchmark.md` §17: the measured A/B tables, the
  blocked buffer path, and the `PERF-P1` statement.

Local suite after the change: **1031/1031 passed** (40.5 s). Commit
`ec4f3bb4f3a7820cacd5b45bcf7336f721c7a5ad`
(`docs: record the single-ue bottleneck ab results`) was pushed by the owner;
`origin/develop` matches, and workflow `Test` run **46395126607** (#98)
completed **success** on that exact SHA at 2026-11-30T10:03Z with all nine jobs
green (gcc, clang, ASan+UBSan, Coverage, Harness resource/memory, Privileged
LTE Mobility TUN, Production DRB GTP-U, Production UE DRB TUN end-to-end,
Production UE EPS lifecycle), re-verified through the public API.

## 10. Unresolved limitations

1. **No throughput improvement was achieved.** The uplink is cwnd-limited by a
   ~30-36 ms srtt whose source is not yet isolated; the downlink loss needs a
   receive buffer this sandbox cannot grant.
2. The namespace sysctl write is denied in this environment, so the buffer arm
   is `BLOCKED_ENVIRONMENT_CAPABILITY`, not a property of the code.
3. The UDP TUN-overload profile was deliberately not repeated.
4. Client-side `ss` retransmission fields (`bytes_retrans`) were not used as a
   segment count; iperf3's `sum_sent.retransmits` is the reported figure.
5. A 10 s A/B is not sustained acceptance; `PERF-P1` remains below target and
   `PERF-P2` is untouched.

## 11. Engineering conclusion

The phase did what it was scoped to do — isolate the boundaries and test one
variable at a time — but did **not** make the user plane faster. Condition 1 of
the work order ("first-loss boundaries are either eliminated or precisely
attributed") is met by attribution: the UE TUN queue and the eNB S1-U socket are
both confirmed and both were exhaustively tested against the two permitted
levers. Conditions 2-8 hold: no new loss, no buffer request reported as
applied, DRB memory and the RLC window unchanged, RLC correctness unaffected,
1031/1031 tests pass, the shared EPC untouched, and cleanup verified.

`ENGINEERING_ACCEPTANCE = PARTIALLY_ACCEPTED`: measurement and attribution are
accepted; the throughput objective is not, and the next step is the ACK-path
latency (srtt) investigation, which needs its own instrumented phase rather than
another watermark or buffer change.
