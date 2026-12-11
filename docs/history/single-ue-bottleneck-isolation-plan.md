# Single-UE bottleneck isolation — plan

Isolated single-UE data-path bottleneck isolation and targeted optimisation.
Baseline `2f96137` (code identical to `5fe0334`; the last commit is AGENTS.md
only). Isolated EPC only; the shared owner EPC is never used for traffic.

## 1. Inputs from the bottleneck isolation work

| Confirmed boundary | Evidence | Question for this phase |
|---|---|---|
| UE TUN queue, uplink | 694,774 drops at 720 Mbit/s offered; radio carried all it was given | Is the 16-packet-per-turn TUN read the drain limit, and does a larger bounded drain change goodput or only drop timing? |
| eNB S1-U socket, downlink | 2,078 drops, 191,232/212,992 B peak | Does the existing `s1u.receiveBufferBytes` + a namespace-scoped `rmem_max` remove the loss, verified by read-back? |
| DRB backpressure, uplink | 1,063 pauses, 8,807 paused turns, 64-PDU high / 16 low watermark | Is 64/16 necessary for correctness on this host, or conservative for single-UE capacity? |
| RLC AM ACK path | 24.7 % byte-identical downlink Uu frames in the UL TCP run; client srtt ≈ 37 ms | Is the duplication retransmission (poll expiry/NACK) and what produces it? |

The 1.07 % radio discrepancy is closed and is not re-investigated.

## 2. Stages

| Stage | Work | Evidence |
|---|---|---|
| A | Repository, CI, binaries, tool audit; plan; evidence dir | this file, `baseline-a.txt` |
| B | Source audit of `UE TUN → lte-ue → DRB → RLC AM → Uu` with runtime counters | `stage-b-tun-audit.md` |
| C | DRB backpressure and RLC AM audit: queue occupancy above/below watermark, pause time, poll/STATUS, out-of-window | `stage-c-backpressure.md` |
| D | eNB S1-U socket audit: creation, `receiveBufferBytes`, requested vs effective, ns-scoped sysctl proof | `stage-d-s1u.md` |
| E | Controlled interleaved A/B on the isolated EPC: UL4 and DL4, 4×225 M, `-t 10 -O 2`, 3 reps per arm | `ab-*` |
| F | Targeted source change(s), one variable per comparison, tests | diff + final report |

## 3. Environment (new, not the previous one)

- New namespaces `ibue` / `ibepc`, veths `ibh0/ibh1`, `ibe0/ibe1`; same internal
  address plan as the multi-UE programme (10.97.0.0/24 S1, 10.98.0.1/32 test endpoint, 10.80.0.0/16
  PDN) because addresses are namespace-local; new mongod dbpath
  `/tmp/iapa/epc-b/mongo`, new log dir, 512 generated subscribers.
- `d10ue`, `d10h0/d10h1`, their rules and `/tmp/d10-iso` are audited and left
  untouched. New UE policy rules go to priority 10001 inside `ibue` only.
- Path proof required: policy-route lookup through the TUN, unbound lookup to a
  dead end, ping through radio + S1-U + UPF.

## 4. Measurement rules

- One variable per A/B; interleaved baseline/modified; ≥3 repetitions; report
  variance and refuse an improvement smaller than it.
- Every socket buffer claim is a read-back (`ss -uanme`), never a request.
- TUN drops are measured, never hidden by enlarging a queue; no buffering added.
- Kernel drops and application loss stay in separate columns.
- 10 s A/B is not 1 Gbps sustained acceptance; `PERF-P1` 60 s remains separate.

## 5. Candidate changes (only after measurement)

1. Bounded UE TUN drain budget (16 → N), bounded and arrival-ordered.
2. DRB uplink watermark, if the measurement shows it is conservative for
   single-UE capacity and memory stays bounded.
3. eNB S1-U `receiveBufferBytes` with a verified namespace-scoped `rmem_max`
   (no host/shared change; `SO_RCVBUFFORCE` forbidden).
4. RLC AM scheduling only if its counters show a concrete defect.

No refactoring outside the measured hotspot; 512-UE registration is out of scope.

## 6. Delivery

`docs/history/single-ue-bottleneck-isolation.md` with the eleven status lines,
per-arm tables, exact commands, read-back values, cleanup verification. Tracked
changes only if an A/B shows a real effect; then full local tests, one concise
commit on `develop` (owner pushes), exact-SHA CI verified afterwards.
